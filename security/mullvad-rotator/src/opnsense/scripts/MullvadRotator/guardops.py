"""Recoverable filter changes, independent of the WireGuard transaction log.

The caller holds the profile lock, then the short model lock. A journal always
means "unconfirmed" to readers, including after a lost fsync or /var reset.
"""
import hashlib
import json
import secrets

import notifications
import profiles
import routing
from storage import require, REV


def checksum(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class GuardChange:
    def __init__(self, eng):
        self.eng = eng
        self.key = 'guard-' + eng.key
        self.job = None
        self.started_here = False

    def pending(self):
        return self.eng.store.path(self.key, False).exists()

    def read(self):
        data = self.eng.store.read(self.key)
        job = data.get('payload')
        require(isinstance(job, dict) and data.get('digest') == checksum(job)
                and job.get('id') == self.eng.key and job.get('phase') in
                ('saving', 'saved', 'loading', 'restoring', 'reloading', 'uncertain', 'confirmed')
                and all(REV.fullmatch(job.get(k, '')) for k in ('before', 'after', 'restore'))
                and (job.get('old') or job.get('new')), 'invalid_journal')
        self.job = job
        return job

    def status(self):
        if not self.pending():
            return {}
        info = dict(guard_status='unconfirmed', guard_loaded=False, critical='guard_unconfirmed')
        try:
            job = self.read()
            info['guard_target'] = job['new'] or job['old']
        except (ValueError, TypeError, OSError):
            info['critical'] = 'invalid_journal'
        return info

    def stage(self, phase):
        self.job['phase'] = phase
        self.eng.store.write(self.key, dict(payload=self.job, digest=checksum(self.job)))

    def warning(self):
        """A blocked action may report a crash between confirmation and unlink."""
        job = self.read()
        if job['phase'] == 'confirmed' and job.pop('uninterrupted', False):
            # Retain the verified phase and all operational evidence. Mark
            # local cleanup due before dispatch can publish this warning.
            self.stage('confirmed')
        return job

    def current(self):
        e = self.eng
        row = profiles.get_rows(e.native).get(e.key)
        require(row and row['draft'] == e.row['draft'] and row['active'] == e.row['active'], 'revision_changed')
        inv = e.native('check', profile=row['draft'])
        require(inv['supported'] and not inv['ha'] and
                ('guards' not in inv or inv['guards'].get(e.key) == row.get('guard')), 'guard_scope')
        e.row = row
        return inv

    def verify_owner(self, rev, plan):
        inv = self.current()
        j = self.job
        if (plan and plan.get('managed') and plan == j['new'] and j['old'] != plan
                and rev == j['after'] and inv['routing_hash'] != j['routing_hash']):
            image = f"{rev}:{inv['routing_hash']}:{inv['revision']}"
            stamp = hashlib.sha256(image.encode()).hexdigest()[:32]
            require(self.eng.row['rev'] == stamp and self.eng.row.get('guard') == plan, 'routing_changed')
            j.update(after=stamp, routing_hash=inv['routing_hash'], revision=inv['revision'])
            rev = stamp
        require(self.eng.row['rev'] == rev and self.eng.row.get('guard') == plan, 'revision_changed')
        require(inv['routing_hash'] == self.job['routing_hash'] and
                inv.get('revision') == self.job['revision'], 'routing_changed')
        return inv

    def save(self, restoring=False):
        j = self.job
        rev, previous, target, after = ((j['after'], None, j['old'], j['restore']) if restoring else
                                       (j['before'], j['old'], j['new'], j['after']))
        self.verify_owner(rev, previous)
        self.eng.native('guard', id=self.eng.key, rev=rev, next_rev=after, previous=previous,
                        guard=target, routing_hash=j['routing_hash'], revision=j['revision'],
                        restore=restoring)
        self.verify_owner(after, target)

    def reload(self, rev, plan, restoring=False):
        self.stage('reloading' if restoring else 'loading')
        self.verify_owner(rev, plan)
        try:
            self.eng.native('reload_guard', profile=self.eng.row['draft'], guard=plan,
                            revision=self.job['revision'], routing_hash=self.job['routing_hash'])
        except Exception:
            # A timeout says nothing about the loaded rules. Never accept a
            # lost acknowledgement of removal. A positive rollback can be
            # confirmed independently even when configd lost its reply.
            inv = self.verify_owner(rev, plan)
            loaded = routing.guard_loaded(self.eng.key, plan, inv)
            if restoring and plan and loaded:
                return
            raise
        inv = self.verify_owner(rev, plan)
        require(routing.guard_loaded(self.eng.key, plan, inv), 'guard_reload')

    def invalidate(self):
        self.eng.revoke_protection()
        # A removal always durably revokes before reload. Do not let a
        # redundant profile write prevent the already journalled rollback.
        if self.eng.store.read(self.eng.key) != self.eng.state:
            self.eng.persist()

    def finish(self, restored=False):
        self.eng.state['guard_status'] = 'restored' if restored else 'confirmed'
        self.eng.persist()
        self.job.update(final_rev=self.eng.row['rev'], final_plan=self.eng.row.get('guard'))
        if self.started_here:
            # Keep this fact across a crash before unlink. An uninterrupted
            # change cannot have published a warning of its own.
            self.job['uninterrupted'] = True
        self.stage('confirmed')
        self.close()
        return {'enabled': bool(self.eng.row.get('guard')), 'restored': restored}

    def close(self):
        # Clear the matching incident while we still hold the verified receipt.
        # A crash before unlink repeats this step only after fresh PF checks.
        if self.job.get('uninterrupted') is not True:
            notifications.guard_confirmed(self.eng, self.job)
        self.eng.store.write(self.key, None)

    def uncertain(self):
        self.started_here = False
        self.job.pop('uninterrupted', None)
        try:
            self.eng.alert(self.eng.key, 'guard_unconfirmed')
        except OSError:
            pass
        # Even if the disk is full, the earlier journal still blocks writes.
        self.invalidate()
        self.stage('uncertain')
        raise ValueError('guard_unconfirmed')

    def reconcile(self, target, automatic=False):
        """Never complete a pending removal. Re-establish the positive plan only."""
        j = self.read()
        require(target and target == (j['new'] or j['old']), 'guard_unconfirmed')
        if j['phase'] == 'confirmed':
            # Power loss between the final durable record and its unlink.
            # Do not undo an already acknowledged explicit removal.
            try:
                inv = self.verify_owner(j['final_rev'], j['final_plan'])
                require(routing.guard_loaded(self.eng.key, j['final_plan'], inv), 'guard_reload')
            except Exception:
                self.uncertain()
            self.close()
            return dict(enabled=bool(j['final_plan']), restored=self.eng.state.get('guard_status') == 'restored')
        require(not automatic or (not j['new'] and j['phase'] != 'uncertain'), 'guard_unconfirmed')
        try:
            self.invalidate()
            inv = self.current()
            row = self.eng.row
            if row['rev'] == j['before'] and row.get('guard') == j['old']:
                self.verify_owner(j['before'], j['old'])
                if j['new'] and j['old'] != j['new']:
                    # No enrollment happened. A new preview and confirmation
                    # are required to edit LAN rules.
                    require(routing.guard_loaded(self.eng.key, j['old'], inv), 'guard_unconfirmed')
                    return self.finish()
                rev = row['rev']
            elif j['new']:
                self.verify_owner(j['after'], target)
                rev = j['after']
            else:
                rev = j['restore']
                if row['rev'] == j['after']:
                    self.stage('restoring')
                    self.save(restoring=True)
            self.reload(rev, target, restoring=True)
        except Exception:
            self.uncertain()
        return self.finish(restored=not j['new'])

    def apply(self, inv, target):
        e = self.eng
        self.started_here = True
        previous = e.row.get('guard')
        report = e.audit(e.row['draft'], inv)
        rev = e.row['rev']
        self.job = dict(id=e.key, old=previous, new=target, before=rev,
                        after=secrets.token_hex(16) if previous != target else rev,
                        restore=secrets.token_hex(16), routing_hash=inv['routing_hash'],
                        revision=inv.get('revision'), time=e.now())
        for key in ('audit', 'plan', 'preview'):
            e.live.pop(key, None)
        e.runtime()
        self.stage('saving')
        try:
            if previous != target:
                self.save()
                self.stage('saved')
                self.invalidate()
            self.reload(self.job['after'], target)
        except Exception as exc:
            # Only a deterministic rejection, unchanged revisions AND a fresh
            # matching PF snapshot can preserve the original evidence.
            if (self.job['phase'] == 'saving' and isinstance(exc, ValueError)
                    and str(exc) in ('invalid_request', 'model_validation', 'guard_lan', 'guard_scope',
                                     'guard_enabled', 'revision_changed', 'routing_changed')):
                try:
                    current = self.verify_owner(rev, previous)
                    fresh = e.audit(e.row['draft'], current)
                    same = (fresh['fingerprint'] == report['fingerprint'] and
                            fresh.get('protection_id') == report.get('protection_id') and
                            routing.guard_loaded(e.key, previous, current))
                except Exception:
                    same = False
                if same:
                    e.store.write(self.key, None)
                    raise
            if target:
                # Save may have taken effect even if its reply was lost.
                # Do not replay a managed LAN write or drop the positive plan.
                if self.job['phase'] == 'saving':
                    try:
                        inv = self.verify_owner(self.job['after'], target)
                        routing.guard_loaded(e.key, target, inv)
                    except Exception:
                        pass
                self.uncertain()
            self.reconcile(previous, automatic=True)
            raise ValueError('guard_restored') from None
        return self.finish()

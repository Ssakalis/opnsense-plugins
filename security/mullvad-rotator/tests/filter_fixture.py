"""Isolated traffic and filter model for recovery tests."""

class Filter:
    def __init__(self):
        self.saved = self.loaded = None
        self.states = {'A/tcp', 'A/dns', 'C/tcp'}
        self.trace = []
        self.failure = None

    def pending(self):
        return bool(self.saved)

    def owned(self, token, inv):
        if not self.saved or self.saved != token:
            raise ValueError('gate_unconfirmed')
        return dict(token=token, phase='hold')

    def arm(self, job, inv):
        self.trace.append('arm')
        self.saved = job['gate']
        if self.failure != 'reload':
            self.loaded = self.saved
        if self.failure != 'states':
            self.states -= {'A/tcp', 'A/dns'}
        self.check(job, inv)

    def check(self, job, inv):
        if self.saved != job['gate'] or self.status(inv) != 'loaded':
            raise ValueError('gate_unconfirmed')

    def status(self, inv):
        if not self.saved and not self.loaded:
            return 'absent'
        if self.loaded != self.saved or self.states != {'C/tcp'}:
            return 'unconfirmed'
        return 'loaded'

    def release(self, job, inv):
        self.trace.append('release')
        if self.failure == 'release':
            raise ValueError('gate_unconfirmed')
        self.loaded = self.saved = None

    def retain_hold(self, job, inv):
        if self.saved is None:
            self.saved = job['gate']

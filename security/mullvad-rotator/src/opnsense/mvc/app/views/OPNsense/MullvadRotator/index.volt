<style>
  #mv .mv-tools { display: flex; flex-wrap: wrap; align-items: center; gap: .75em; margin: 0 0 1em }
  #mv .mv-tools label { margin-bottom: 0 }
  #mv section { padding: 1.25em; overflow-wrap: anywhere }
  #mv section[hidden], #mv [hidden] { display: none !important }
  #mv .mv-columns { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(100%,29em),1fr)); gap: 1.5em }
  #mv .mv-control { margin-bottom: 1em }
  #mv .mv-control small, #mv #mv_profile_form small { display: block; margin-top: .3em }
  #mv .mv-grid { max-height: 34em; overflow: auto; margin-bottom: 1em }
  #mv .mv-grid th { position: sticky; top: 0; background: Canvas; color: CanvasText }
  #mv table th, #mv .mv-grid td { vertical-align: middle }
  #mv select[multiple] { overflow-y: auto !important }
  #mv #mv_profile_form .form-control { width: 100%; max-width: 100% }
  #mv #mv_profile_form tr > td:last-child { padding-left: 1em }
  #mv #mv_profile_form select[multiple] ~ a { display: none }
  #mv h3 { margin-top: .3em }
  #mv .mv-pager { display: flex; align-items: center; gap: .75em; margin-bottom: 1em }
  #mv .mv-message { overflow-wrap: anywhere; white-space: pre-line }
  #mv .mv-changed { font-weight: bold }
  #mv_catalog summary, #mv_rotation summary, #mv_tunnel_setup summary { display: list-item; cursor: pointer; margin: .5em 0 }
</style>
<div id="mv">
    <div id="mv_toolbar" class="mv-tools"></div>
    <div id="mv_msg" class="mv-message" role="status" aria-live="polite">{{ lang._('Please wait...') }}</div>
    <div id="mv_work" class="mv-message" role="status" aria-live="polite"></div>
    <ul class="nav nav-tabs" id="mv_nav"></ul>
    <div class="content-box">
        <section id="mv_overview"></section>
        <section id="mv_profiles" hidden>
            <div id="mv_profile_intro"></div>
            {{ partial("layout_partials/base_form", ['fields':profileForm,'id':'mv_profile_form']) }}
            <div id="mv_profile_actions"></div>
        </section>
        <section id="mv_catalog" hidden></section>
        <section id="mv_rotation" hidden></section>
        <section id="mv_watchdog" hidden></section>
        <section id="mv_notifications" hidden></section>
        <section id="mv_routing" hidden></section>
        <section id="mv_history" hidden></section>
    </div>
</div>
<script>
    $(document).ready(window.mvStart);
</script>

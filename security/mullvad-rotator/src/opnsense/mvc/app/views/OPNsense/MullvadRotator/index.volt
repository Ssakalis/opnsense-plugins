<style>
  #mv .mv-tools { display: flex; flex-wrap: wrap; align-items: center; gap: .75em; margin: 0 0 1em }
  #mv .mv-tools label { margin-bottom: 0 }
  #mv .mv-tools > *, #mv .mv-columns > *, #mv .mv-pager > * { min-width: 0; max-width: 100% }
  #mv section { padding: 1.25em; overflow-wrap: anywhere }
  #mv section[hidden], #mv [hidden] { display: none !important }
  #mv .mv-columns { display: grid; grid-template-columns: repeat(auto-fit,minmax(min(100%,29em),1fr)); gap: 1.5em }
  #mv .mv-details dl > div { display: grid; grid-template-columns: minmax(12em,38%) minmax(0,1fr); gap: .5em; padding: .55em; border-top: 1px solid rgba(140,140,140,.3) }
  #mv .mv-details dl > div:nth-child(odd) { background: rgba(140,140,140,.06) }
  #mv .mv-details dd { margin: 0 }
  #mv .mv-details .btn-link { padding: 0; text-align: left }
  #mv .mv-control { margin-bottom: 1em }
  #mv .mv-control small, #mv #mv_profile_form small { display: block; margin-top: .3em }
  #mv .mv-data { margin-bottom: 1em; min-width: 0 }
  #mv .mv-data .table-responsive { max-width: 100%; margin: 0; overflow: auto; overscroll-behavior-x: contain }
  #mv .mv-data table { width: max-content; min-width: 100%; max-width: none; margin: 0 }
  #mv .mv-data th, #mv .mv-data td { max-width: min(22em,70vw); white-space: normal; word-break: normal; overflow-wrap: break-word }
  #mv .mv-scroll-hint { display: block; margin-bottom: .4em }
  #mv .mv-grid { max-height: min(34em,66vh) }
  #mv .mv-grid th { position: sticky; top: 0; z-index: 1; background: Canvas; color: CanvasText }
  #mv table th, #mv .mv-grid td { vertical-align: middle }
  #mv select[multiple] { overflow-y: auto !important }
  #mv #mv_profile_form .form-control { width: 100%; max-width: 100% }
  #mv #mv_profile_form tr > td:last-child { padding-left: 1em }
  #mv #mv_profile_form select[multiple] ~ a { display: none }
  #mv h3 { margin-top: .3em }
  #mv .mv-pager { display: flex; flex-wrap: wrap; align-items: center; gap: .75em; margin-bottom: 1em }
  #mv .mv-message { overflow-wrap: anywhere; white-space: pre-line }
  #mv .mv-changed { font-weight: bold }
  #mv summary { display: list-item; cursor: pointer; margin: .5em 0 }
  @media (max-width: 767px) {
    #mv { padding-bottom: calc(4em + env(safe-area-inset-bottom,0px)); line-height: 1.4 }
    #mv :focus { scroll-margin-block: 4em calc(4em + env(safe-area-inset-bottom,0px)) }
    #mv section { padding: .75em }
    #mv h3 { font-size: 1.25em }
    #mv .mv-columns { grid-template-columns: minmax(0,1fr); gap: .6em }
    #mv .mv-details dl > div { display: block }
    #mv .mv-details dt { margin-bottom: .2em }
    #mv .mv-details dd { line-height: 1.4 }
    #mv_nav { display: grid; grid-template-columns: repeat(2,minmax(0,1fr)); gap: 2px; margin-bottom: .5em }
    #mv_nav::before, #mv_nav::after { display: none }
    #mv_nav li { margin: 0; float: none }
    #mv_nav li > a { display: flex; align-items: center; justify-content: center; text-align: center; height: 100%; min-height: 44px; padding: .35em .2em; font-size: clamp(13px,4vw,15px); line-height: 1.2; text-wrap: balance }
    #mv_nav li.active > a { font-weight: bold; border-bottom-color: currentColor }
    #mv .btn, #mv summary { min-height: 44px; white-space: normal }
    #mv summary { padding: .65em 0 }
    #mv .form-control { max-width: 100%; min-width: 0; min-height: 44px; font-size: 16px }
    #mv input[type=checkbox] { width: 20px; height: 20px; vertical-align: middle; margin-top: 0 }
    #mv .checkbox label { padding-left: 1.75em }
    #mv .checkbox input { margin-left: -1.75em }
    #mv .mv-data td, #mv .mv-data th { padding: .6em; line-height: 1.35 }
    #mv_profile_form colgroup { display: none }
    #mv_profile_form table, #mv_profile_form tbody, #mv_profile_form tr, #mv_profile_form td { display: block; width: 100%; white-space: normal }
    #mv #mv_profile_form tr > td { padding: .25em .5em; border-top: 0 }
    #mv #mv_profile_form tr > td:first-child { padding-top: .75em }
    #mv #mv_profile_form tr > td:last-child { padding-left: .5em }
    #mv_profile_form .bootstrap-select { width: 100% !important }
    #mv_profile_form .filter-option { white-space: normal; overflow-wrap: anywhere }
  }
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

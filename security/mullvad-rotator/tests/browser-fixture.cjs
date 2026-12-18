// Synthetic, offline data shared by jsdom and the optional Chromium layout check.
const uuid = i => '00000000-0000-4000-8000-' + String(i).padStart(12, '0');
const profile = {
    notify_channels:[],notify_events:['problem','recovery'],notify_summary:'off',
    prefer_owned:false,ram_only:false,excluded_providers:[],preferred_cities:[],preferred_hosts:[],
    multihop:true, quantum:false, ban_minutes:60, id:uuid(1), name:'Home', server:uuid(2), peer:uuid(3), instance:7, interface:'opt7', gateway4:uuid(4),
    gateway6:'', wan:'wan', uplinks:['wan','wan2'], source_interfaces:['lan'], source_alias:'CLIENTS', local_alias:'LOCAL',
    alias6:'', outer:4, ipv6:'block', entry_countries:['DE'], exit_countries:['FR'], excluded_countries:[],
    different_countries:true, different_providers:false, no_swap:true, entry_mode:'include', exit_mode:'include',
    entry_hosts:[],exit_hosts:[],entry_providers:[],exit_providers:[],entry_cities:[],exit_cities:[],
    entry_owned:'any',exit_owned:'any',schedule:true,days:[1,3],at:'04:00',refresh_at:'03:45',target_ms:50,
    attempts:3,interval:5,threshold:3,watchdog:false,limit:3,retries:1,cooldown:15,grace:120,retention:30,
    targets:['cloudflare','quad9']
};
const badName = '<img src=x onerror=alert(1)>';
const relay = (n, country) => ({
    hostname:'test-wg-' + String(n).padStart(3, '0'), active:true, country_code:country, city_name:'City',
    ipv4_addr_in:'192.0.2.' + (n+1), errors:[],
    provider:badName, entry_reasons:n % 2 ? ['country_filter'] : [], exit_reasons:n % 2 ? [] : ['country_filter']
});
const server = (i,id,peer) => ({uuid:uuid(id), name:'Alpha', instance:i, interface:'wg' + i,
    enabled:true, disableroutes:true, peers:[uuid(peer)], tunneladdress:['10.0.0.1/32']});
const inv = {servers:[server(7,2,3),server(12,8,9)], clients:[3,9].map(n => ({
    name:'Peer ' + n,uuid:uuid(n),enabled:true,serveraddress:'8.8.8.8',serverport:51820
})), enabled:true,supported:true,aliases:['CLIENTS','LOCAL'].map(name => ({name,type:'host'})),
gateways:[{uuid:uuid(4),interface:'opt7',family:4,name:'VPN',gateway:'10.0.0.2'}],
interfaces:['lan','wan','wan2','opt7','opt12'].map(id => ({id, device:id.replace('opt','wg'), name:id})),timezone:'Europe/Berlin'};
const guardPlan = {sources:['192.0.2.10'],lan:'lan',uplinks:['wan','wan2']};
const fullPlan = {...guardPlan,managed:{
    alias:'CLIENTS',local:'LOCAL',probe:'10.0.0.1',gateway:'VPN_GW',device:'wg7',next_hop:'10.0.0.2'
}};

const allRights = Object.fromEntries(('save activate pause resume remove release baseline clear record notifytest installhelper guard tunnel gateway rotate manual reassign restore check measure refresh').split(' ').map(k=>[k,true]));
const activeActions = Object.fromEntries(('rotate manual restore check repair watchdog baseline release resume').split(' ').map(k=>[k,'']));
module.exports = {allRights,activeActions,uuid,profile,badName,relay,server,inv,guardPlan,fullPlan};

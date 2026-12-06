const {test} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const {mount,tick} = require('./component-helper.cjs');
const messages = require('../public/i18n/en/translation.json');
const policy = {domain:'a.test',mode:'off',revision:7,epoch:null,operational:false,sso_behavior:'proven_session',sso_max_age_seconds:3600,issues:[]};
async function ready() {
 const h=mount(path.resolve(__dirname,'../src/views/Mfa.vue'),messages); await tick();
 h.complete(h.requests[0],{realms:[{name:'a.test'}]}); await tick(); const load=h.vm.selectRealm('a.test'); await tick(); h.complete(h.requests.at(-1),policy); await load;
 h.vm.username='Alice'; await tick(); const lookup=h.vm.lookupUsers(); await tick();h.complete(h.requests.at(-1),{users:[{user_id:'u1',ldap_id:'l1',username:'Alice',otp_configured:true,blocked:false}]}); await lookup; h.vm.selectedUserId='u1'; await tick();h.vm.resetConfirmation='reset-totp-and-revoke-sessions'; await tick(); return h;
}
test('partial or blocked reset output cannot claim completed reset',async()=>{
 const h=await ready();const reset=h.vm.resetUser();await tick();h.complete(h.requests.at(-1),{user_id:'u1',blocked:true,retryable:true,issues:['reset_incomplete'],revision:8});await tick();
 if(h.requests.at(-1).action==='get-mfa-policy'){h.complete(h.requests.at(-1),policy);}
 await reset;await tick();assert.doesNotMatch(h.vm.$el.textContent,/Backend completed the reset/);assert.match(h.vm.$el.textContent,/partially applied/);assert.match(h.vm.$el.textContent,/may remain blocked/);h.vm.$destroy();
});
test('operational policy does not label enrollment or blocked flags as operational assurance',async()=>{
 const h=await ready();assert.doesNotMatch(h.vm.$el.textContent,/TOTP enrolled[^;]+Yes \(backend reports operational\)/);h.vm.$destroy();
});

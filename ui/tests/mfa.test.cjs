const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { mount, tick } = require('./component-helper.cjs');
const target = path.resolve(__dirname, '../src/views/Mfa.vue');
const messages = require('../public/i18n/en/translation.json');
test('central MFA defaults to off and never mutates on mount', async () => {
  const h = mount(fs.existsSync(target) ? target : path.resolve(__dirname,'../src/views/Access.vue'), messages);
  await tick();
  assert.match(h.vm.$el.textContent, /Central MFA/);
  assert.equal(h.requests.filter(t => t.action === 'alter-mfa-policy').length, 0);
  assert.equal(h.vm.mode, 'off');
  h.vm.$destroy();
});

const policy = (extra = {}) => ({domain:'a.test',mode:'off',revision:7,epoch:null,operational:false,sso_behavior:'proven_session',sso_max_age_seconds:3600,issues:[],...extra});
async function ready() {
  const h = mount(target, messages);
  await tick(); h.complete(h.requests[0], {realms:[{name:'a.test'},{name:'b.test'}]}); await tick();
  const select = h.vm.$el.querySelector('select'); select.value='a.test'; select.dispatchEvent(new window.Event('change',{bubbles:true})); await tick();
  h.complete(h.requests.at(-1), policy()); await tick(); return h;
}
test('enable requires explicit confirmation, age bounds and exact CAS request', async () => {
  const h = await ready();
  assert.match(h.vm.$el.textContent, /Revision: 7/);
  h.vm.mode='password_totp'; await tick();
  assert.equal(h.vm.$el.querySelector('[data-test="save"]').disabled,true);
  h.vm.confirmed=true; h.vm.maxAge=299; await tick();
  assert.equal(h.vm.$el.querySelector('[data-test="save"]').disabled,true);
  h.vm.maxAge=3600; await tick();
  h.vm.$el.querySelector('[data-test="save"]').click(); await tick();
  assert.deepEqual(h.requests.at(-1).data,{domain:'a.test',mode:'password_totp',sso_max_age_seconds:3600,expected_revision:7,confirm:true});
  assert.equal(h.vm.$el.querySelector('select').disabled,true);
  h.complete(h.requests.at(-1), policy({mode:'password_totp',revision:8,operational:true})); await tick();
  assert.equal(h.vm.policy.revision,8);
  assert.match(h.vm.$el.textContent,/certificate-only/i);
  h.vm.$destroy();
});

test('exact lookup and destructive reset bind immutable identity and revision, not enrollment assurance', async () => {
  const h=await ready();
  h.vm.username='Alice'; await tick();
  const lookup=h.vm.lookupUsers(); await tick();
  assert.deepEqual(h.requests.at(-1).data,{domain:'a.test',username:'Alice'});
  h.complete(h.requests.at(-1),{users:[{user_id:'uuid-1',username:'Alice',ldap_id:'ldap-1',otp_configured:true,blocked:false,password:'MUST_NOT_RENDER'}]}); await lookup; await tick();
  assert.doesNotMatch(h.vm.$el.textContent,/MUST_NOT_RENDER/);
  assert.match(h.vm.$el.textContent,/Enrollment is not proof/);
  h.vm.selectedUserId='uuid-1'; h.vm.resetConfirmation='wrong'; await tick();
  assert.equal(h.vm.$el.querySelector('[data-test="reset"]').disabled,true);
  h.vm.resetConfirmation='reset-totp-and-revoke-sessions'; await tick();
  h.vm.$el.querySelector('[data-test="reset"]').click(); await tick();
  assert.deepEqual(h.requests.at(-1).data,{domain:'a.test',user_id:'uuid-1',expected_ldap_id:'ldap-1',expected_revision:7,confirmation:'reset-totp-and-revoke-sessions'});
  h.fail(h.requests.at(-1)); await tick();
  assert.equal(h.vm.policy,null);
  assert.match(h.vm.$el.textContent,/partially applied/);
  assert.doesNotMatch(h.vm.$el.textContent,/Reset successful/);
  h.vm.$destroy();
});

test('realm changes discard old policy and lookup completions and navigation removes listeners',async()=>{
 const h=await ready();
 h.vm.username='Alice'; await tick(); const lookup=h.vm.lookupUsers(); await tick(); const old=h.requests.at(-1);
 const switchRealm=h.vm.selectRealm('b.test'); await tick(); const current=h.requests.at(-1);
 h.complete(old,{users:[{user_id:'old',username:'Alice',ldap_id:'old',otp_configured:true,blocked:false}]}); await lookup; await tick();
 assert.equal(h.vm.users.length,0); assert.equal(h.vm.policy,null);
 h.complete(current,policy({domain:'b.test',revision:19})); await switchRealm; await tick(); assert.equal(h.vm.policy.revision,19);
 const late=h.vm.selectRealm('a.test'); await tick(); const request=h.requests.at(-1); [].concat(h.vm.$options.beforeRouteLeave)[0].call(h.vm,{}, {},()=>{});
 h.complete(request,policy({revision:99})); await late; await tick(); assert.equal(h.vm.policy,null);
 assert.equal(h.vm.mfaTasks.size,0);
 h.vm.$destroy();
});
test('backend failure and malformed state remain unknown with no raw error or green protection',async()=>{
 const h=await ready(); const load=h.vm.selectRealm('a.test'); await tick();
 h.complete(h.requests.at(-1),policy({operational:undefined,issues:['SECRET_BACKEND_TRACE']})); await load; await tick();
 assert.equal(h.vm.policy,null); assert.match(h.vm.$el.textContent,/unknown/i); assert.doesNotMatch(h.vm.$el.textContent,/SECRET_BACKEND_TRACE/);
 const retry=h.vm.selectRealm('a.test'); await tick(); h.fail(h.requests.at(-1)); await retry; await tick();
 assert.equal(h.vm.policy,null); assert.match(h.vm.$el.textContent,/Unable to verify/); h.vm.$destroy();
});
test('age upper bound, non-integer and implicit confirmation prevent mutation',async()=>{
 const h=await ready();
 for (const age of [86401,3600.5,NaN]) { h.vm.maxAge=age; h.vm.confirmed=true; await tick(); await h.vm.savePolicy(); }
 h.vm.maxAge=86400; h.vm.confirmed=false; await tick(); await h.vm.savePolicy();
 assert.equal(h.requests.filter(t=>t.action==='alter-mfa-policy').length,0);
 h.vm.$destroy();
});
test('reset completion refreshes state instead of claiming enrollment achieved',async()=>{
 const h=await ready(); h.vm.username='Alice'; await tick(); const lookup=h.vm.lookupUsers(); await tick();
 h.complete(h.requests.at(-1),{users:[{user_id:'u1',username:'Alice',ldap_id:'l1',otp_configured:true,blocked:true}]}); await lookup;
 h.vm.selectedUserId='u1'; await tick(); h.vm.resetConfirmation='reset-totp-and-revoke-sessions'; await tick(); const reset=h.vm.resetUser(); await tick();
 h.complete(h.requests.at(-1),{user_id:'u1',blocked:false,retryable:false,issues:[],revision:8}); await tick(); assert.equal(h.requests.at(-1).action,'get-mfa-policy');
 h.complete(h.requests.at(-1),policy({revision:8})); await reset; await tick();
 assert.equal(h.vm.users.length,0); assert.match(h.vm.$el.textContent,/re-enrollment/); assert.doesNotMatch(h.vm.$el.textContent,/MFA achieved/); h.vm.$destroy();
});

// Exercise the embedded UI against mock HTTP responses. No network access.
const fs = require('node:fs')
const vm = require('node:vm')
const assert = require('node:assert/strict')
const page = fs.readFileSync(__dirname + '/../main/index.html', 'utf8')
assert.ok(page.includes('lang="en"'))
assert.doesNotMatch(page, /[а-яё]/i)
const fields = Object.fromEntries([...page.matchAll(/id="(\w+)"/g)].map(m =>
  [m[1], {value:'', scrollIntoView(){}, reset(){}}]))
fields.settings.hidden = true
const event = {preventDefault(){}}
const stats = {
  online:true, ip:'192.0.2.1', clients:1, up:12, down:860, free:203776, min:180224,
  mode:2, blocked:1, split:48, dropped:21, missed:0, hello:6, rst:1, alert:0,
  replies:10, queries:11, videoHello:2, videoAttempts:3, retries:4, videoKiB:1024
}
let saved, tick, fail, answer = 401
const context = {
  TextEncoder,
  document: {getElementById: name => fields[name]},
  clearTimeout(){ tick = null },
  setTimeout(fn){ tick = fn },
  async fetch(path, options) {
    if (fail) throw Error()
    if (path === '/save') saved = options.body
    return {ok:answer === 200, status:answer, text:async ()=>'Saved', json:async ()=>stats}
  }
}
vm.runInNewContext(page.split('<script>')[1].split('</script>')[0], context)
async function test(){
  fields.auth.value='x'.repeat(10)
  await fields.login.onsubmit(event)
  assert.equal(fields.settings.hidden,true)
  assert.match(fields.notice.textContent,/Incorrect/)
  answer=200
  await fields.login.onsubmit(event)
  assert.equal(fields.settings.hidden,false)
  assert.equal(fields.auth.value,'')
  assert.equal(fields.mode.value,'2')
  assert.equal(fields.udp.checked,true)
  assert.equal(fields.ip.textContent,stats.ip)
  assert.equal(fields.free.textContent,'199 KiB')
  assert.equal(fields.down.textContent,'860 kbit/s')
  assert.equal(fields.dns.textContent,'10 / 11')
  fields.mode.value='0'
  fields.udp.checked=false
  fail=true
  await tick()
  assert.match(fields.state.textContent,/Reconnecting/)
  fail=false
  stats.online=false
  await tick()
  assert.equal(fields.state.textContent,'Offline')
  assert.equal(fields.ip.textContent,'')
  answer=400
  await fields.settings.onsubmit(event)
  assert.equal(saved,'\n\n\n\n00')
  assert.equal(fields.settings.hidden,false)
  assert.equal(fields.save.disabled,false)
  fields.ssid.value='é'.repeat(17)
  await fields.settings.onsubmit(event)
  assert.match(fields.notice.textContent,/SSID/)
  fields.ssid.value='Test & + %'
  fields.key.value='x'.repeat(10)
  fields.mode.value='3'
  fields.udp.checked=true
  answer=200
  await fields.settings.onsubmit(event)
  assert.equal(saved,'Test & + %\n'+'x'.repeat(10)+'\n\n\n31')
  assert.equal(fields.settings.hidden,true)
  assert.equal(fields.login.hidden,false)
  assert.equal(tick,null)
  await fields.login.onsubmit(event)
  fields.logout.onclick()
  assert.equal(fields.settings.hidden,true)
  assert.equal(tick,null)
  console.log('PASS: login, metrics, polling, reconnect, validation, save, logout')
}
test().catch(error=>{console.error(error);process.exitCode=1})

// Exercise the embedded UI against mock HTTP responses. No network access.
const fs = require('node:fs')
const vm = require('node:vm')
const assert = require('node:assert/strict')
const page = fs.readFileSync(__dirname + '/../main/index.html', 'utf8')
const fields = Object.fromEntries([...page.matchAll(/id="(\w+)"/g)].map(m =>
  [m[1], {value:'', scrollIntoView(){}}]))
fields.settings.hidden = true
let saved
const context = {
  document: {getElementById: name => fields[name]},
  clearTimeout(){}, setTimeout(){},
  async fetch(path, options) {
    if (path === '/save') saved = options.body
    return {ok:true, text:async ()=>'OK', headers:{get: k => k==='X-UDP' ? '1':'2'}}
  }
}
vm.runInNewContext(page.split('<script>')[1].split('</script>')[0], context)
async function test(){
  await fields.check.onclick()
  assert.equal(fields.settings.hidden,false)
  assert.equal(fields.mode.value,'2')
  assert.equal(fields.udp.checked,true)
  fields.mode.value='0'
  fields.udp.checked=false
  await fields.check.onclick()
  await fields.settings.onsubmit({preventDefault(){}})
  assert.equal(saved,'\n\n\n\n00')
  fields.ssid.value='Test & + %'
  fields.key.value='x'.repeat(10)
  fields.mode.value='3'
  fields.udp.checked=true
  await fields.settings.onsubmit({preventDefault(){}})
  assert.equal(saved,'Test & + %\n'+'x'.repeat(10)+'\n\n\n31')
  console.log('PASS: mode restore, polling, form encoding, blank fields')
}
test().catch(error=>{console.error(error);process.exitCode=1})


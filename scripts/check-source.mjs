import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {readFileSync} from 'node:fs'

const root=new URL('../',import.meta.url)
const read=name=>JSON.parse(readFileSync(new URL(name,root),'utf8'))
const {version,references,registryProjectionSHA256}=read('.github/solovey-sources.json')
assert.equal(version,1)
assert.equal(createHash('sha256').update(JSON.stringify({version,references})).digest('hex'),registryProjectionSHA256)
const own=references['component-blockcheck.module'],host=references['host.module']
assert.match(own,/^github\.com\/[A-Za-z0-9-]+\/solovey-component-blockcheck$/)
assert.match(host,/^github\.com\/[A-Za-z0-9-]+\/solovey-host$/)
assert.deepEqual(read('SOURCE_PROVENANCE.json').sourceOwners,[own])
const mod=JSON.parse(execFileSync('go',['mod','edit','-json'],{cwd:root,encoding:'utf8'}))
assert.equal(mod.Module.Path,own)
assert.ok(!mod.Replace?.length,'module source substitution is forbidden')
assert.deepEqual(mod.Require.filter(item=>item.Path.endsWith('/solovey-host')),[{Path:host,Version:'v0.12.10'}])

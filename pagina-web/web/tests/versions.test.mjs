import assert from 'node:assert'
import { isVersion, upgrade, verdict } from '../src/versions.js'
import { decodeSelection, encodeSelection } from '../src/share.js'

const ev = (products, fixed, ecosystems) => ({ kind: 'vuln', title: 't', data: { products, fixed_versions: fixed, ecosystems } })
const check = (e, tech, v) => verdict(e, tech, v)?.status
const apache = ev(['Apache', 'HTTP Server', 'Apache Software Foundation'], ['2.4.60'])
assert.strictEqual(check(apache, 'apache', '2.4.50'), 'afectada')
assert.strictEqual(verdict(apache, 'apache', '2.4.50').fix, '2.4.60')
assert.strictEqual(check(apache, 'apache', '2.4.60'), 'arreglada')
assert.strictEqual(check(apache, 'apache', '2.2.1'), 'sin-confirmar', 'otra rama')
assert.strictEqual(check(ev(['django'], ['4.2.9', '5.0.1']), 'django', '5.0.0'), 'afectada', 'rama correcta')
assert.strictEqual(verdict(ev(['django'], ['4.2.9', '5.0.1']), 'django', '5.0.0').fix, '5.0.1')
assert.strictEqual(check(ev(['postgresql'], ['16.5']), 'postgresql', '16.1'), 'afectada', 'postgres: la rama es el número mayor')
assert.strictEqual(check(ev(['nginx'], ['1:1.14.1-9.el8'], ['tuxcare:centos:8.4']), 'nginx', '1.14.0'), 'sin-confirmar', 'versión de distribución')
assert.strictEqual(check(ev(['nginx'], ['1.27.1+deb13'], ['debian:13']), 'nginx', '1.27.0'), 'sin-confirmar')
assert.strictEqual(verdict(ev(['nginx-gateway-fabric'], ['2.9.2']), 'nginx', '1.24.0'), null, 'otro producto: no opina')
assert.strictEqual(verdict(ev(['curl'], ['8.23.0']), 'openssl', '3.0.0'), null)
assert(isVersion('1.24') && isVersion('v2.4.60') && !isVersion('latest') && !isVersion('1.24; rm'))

const sel = { techs: ['docker', 'nginx', 'grafana labs'], versions: { nginx: '1.24.0', docker: 'malo' } }
const code = encodeSelection(sel)
assert.deepStrictEqual(decodeSelection(`#/tecnologia/elegir?s=${code}`), { techs: ['docker', 'nginx', 'grafana labs'], versions: { nginx: '1.24.0' } })
assert.strictEqual(decodeSelection('#/tecnologia/elegir'), null)
assert.strictEqual(decodeSelection('#/tecnologia/elegir?s=%E0%A4%A'), null, 'enlace roto')
assert.strictEqual(decodeSelection(`#/tecnologia/elegir?s=${Array(200).fill('x').map((x, i) => x + i).join(',')}`).techs.length, 60)
console.log('versions ok')
assert.strictEqual(check(ev(['postgresql'], ['9.6.3']), 'postgresql', '9.4.1'), 'sin-confirmar', 'antes de la 10 la rama son dos números')
console.log('postgres ok')

const list = [apache, ev(['apache'], ['2.4.72']), ev(['nginx'], ['9.9.9'])]
assert.deepStrictEqual(upgrade(list, 'apache', '2.4.50'), { count: 2, fix: '2.4.72' })
assert.strictEqual(upgrade(list, 'apache', '2.4.80'), null)
console.log('upgrade ok')

const ranged = (affected, fixed = []) => ({ kind: 'vuln', title: 't', data: { products: ['x'], fixed_versions: fixed, affected } })
const r = ranged([{ n: 'apache http server', from: '2.4.17', lte: '2.4.63' }], ['2.4.64'])
assert.deepStrictEqual(verdict(r, 'apache', '2.4.50'), { status: 'afectada', fix: '2.4.64' })
assert.strictEqual(check(r, 'apache', '2.4.10'), 'no-afectada')
assert.strictEqual(check(r, 'apache', '2.4.64'), 'no-afectada')
assert.strictEqual(verdict(ranged([{ n: 'nginx', lt: '1.30.1' }]), 'nginx', '1.24.0').fix, '1.30.1')
assert.strictEqual(check(ranged([{ n: 'nginx', lt: '1.20.0' }, { n: 'nginx', partial: true }]), 'nginx', '1.24.0'), 'sin-confirmar', 'lista incompleta: no se descarta')
assert.strictEqual(verdict(ranged([{ n: 'nginx', eco: 'debian:13', lt: '1.30.1' }]), 'nginx', '1.24.0'), null, 'numeración de distribución')
console.log('ranges ok')

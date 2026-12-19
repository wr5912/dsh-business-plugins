import assert from 'node:assert/strict'
import test from 'node:test'
import { apply, describeRelease } from '../index.mjs'
import manifest from '../package.json' with { type: 'json' }
import { describeRelease as describePlatformRelease } from '@hep-platform/release-info'

test('通过作用域服务读取实际装载的发布身份', () => {
  const services = new Map()
  apply({ provide(name, read) { services.set(name, read) } })
  assert.equal(services.size, 1)
  assert.deepEqual(services.get('hepBusinessReleaseInfo')(), { name: manifest.name, version: manifest.version, domain: 'business', platform: describePlatformRelease() })
  assert.ok(Object.isFrozen(describeRelease()))
})

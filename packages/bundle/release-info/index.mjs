import manifest from './package.json' with { type: 'json' }
import { describeRelease as describePlatformRelease } from '@hep-platform/release-info'

export const name = 'hep-business-release-info'

export function describeRelease() {
  return Object.freeze({ name: manifest.name, version: manifest.version, domain: 'business', platform: describePlatformRelease() })
}

export function apply(ctx) {
  ctx.provide('hepBusinessReleaseInfo', describeRelease)
}

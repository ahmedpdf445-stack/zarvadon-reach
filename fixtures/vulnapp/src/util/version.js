import semver from 'semver';

export function checkVersion(current) {
  if (!semver.valid(current)) return 'invalid';
  return semver.gte(current, '1.0.0') ? 'supported' : 'unsupported';
}

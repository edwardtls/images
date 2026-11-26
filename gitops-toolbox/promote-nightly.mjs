import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

const registry = 'harbor.apps.d00s.org';
const repository = 'd00s/gitops-toolbox';
const origin = `https://${registry}`;
const digest = process.argv[2];
if (!/^sha256:[a-f0-9]{64}$/.test(digest ?? '')) throw new Error('Invalid image digest');

const config = JSON.parse(readFileSync(`${process.env.DOCKER_CONFIG}/config.json`, 'utf8'));
const auth = config.auths?.[registry]?.auth;
if (!auth) throw new Error('Harbor robot authentication is unavailable');
const basic = { Authorization: `Basic ${auth}` };

async function request(path, options) {
  const response = await fetch(origin + path, { ...options, signal: AbortSignal.timeout(30_000) });
  if (!response.ok) throw new Error(`Harbor returned HTTP ${response.status} for ${path}`);
  return response;
}

const tokenPath = '/service/token?' + new URLSearchParams({
  service: 'harbor-registry',
  scope: `repository:${repository}:pull,push`,
});
const { token } = await request(tokenPath, { headers: basic }).then(response => response.json());
if (!token) throw new Error('Harbor did not issue a registry token');
const manifestPath = `/v2/${repository}/manifests/`;
const mediaType = 'application/vnd.oci.image.index.v1+json';
const registryHeaders = { Authorization: `Bearer ${token}`, Accept: mediaType };
const manifest = await request(manifestPath + digest, { headers: registryHeaders });
const bytes = Buffer.from(await manifest.arrayBuffer());
if (`sha256:${createHash('sha256').update(bytes).digest('hex')}` !== digest) {
  throw new Error('Registry index digest does not match the tested build');
}

const images = JSON.parse(bytes).manifests.filter(image => image.platform?.os === 'linux');
if (images.map(image => image.platform.architecture).sort().join(',') !== 'amd64,arm64') {
  throw new Error('Expected exactly one linux/amd64 and one linux/arm64 image');
}

const pending = new Map(images.map(image => [image.platform.architecture, image.digest]));
const deadline = Date.now() + 12 * 60_000;
while (pending.size && Date.now() < deadline) {
  for (const [arch, child] of pending) {
    const path = `/api/v2.0/projects/d00s/repositories/gitops-toolbox/artifacts/${child}?with_scan_overview=true`;
    const artifact = await request(path, { headers: basic }).then(response => response.json());
    const scan = artifact.scan_overview?.['application/vnd.security.vulnerability.report; version=1.1'];
    if (scan?.scan_status === 'Error' || scan?.scan_status === 'Stopped') {
      throw new Error(`Trivy scan failed for linux/${arch}`);
    }
    if (scan?.scan_status !== 'Success') continue;
    console.log(`linux/${arch}: Trivy severity ${scan.severity}; counts ${JSON.stringify(scan.summary?.summary ?? {})}`);
    if (scan.severity === 'Critical') throw new Error(`Critical finding in linux/${arch}; nightly was held`);
    pending.delete(arch);
  }
  if (pending.size) await sleep(15_000);
}
if (pending.size) throw new Error(`Trivy scans did not finish: ${[...pending.keys()].join(', ')}`);

// Obtain a fresh push token after the scan wait.
const push = await request(tokenPath, { headers: basic }).then(response => response.json());
if (!push.token) throw new Error('Harbor did not issue a fresh registry token');
const headers = { ...registryHeaders, Authorization: `Bearer ${push.token}` };
await request(manifestPath + 'nightly', {
  method: 'PUT', headers: { ...headers, 'Content-Type': mediaType }, body: bytes,
});
const published = await request(manifestPath + 'nightly', { method: 'HEAD', headers });
if (published.headers.get('docker-content-digest') !== digest) {
  throw new Error('The published nightly tag has the wrong digest');
}
console.log(`Promoted ${registry}/${repository}:nightly@${digest}`);

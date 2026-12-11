'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Card, Empty } from '@/components/ui';
import { FleetShell, useCaps } from '@/components/fleet/FleetShell';
import { Gate, Notice, Problems, QueryState, btnPrimary, input, labelCls } from '@/components/fleet/parts';
import { fleet } from '@/lib/fleet';
import {
  ADMIN, ARCHES, CAP, PLATFORMS, SOFTWARE_FORMATS, type SoftwareMeta, errorMessage, errorStatus, formatBytes, formatTime,
  shortSha, validateSoftwareMeta,
} from '@/lib/fleet-core';

const EMPTY: SoftwareMeta = {
  software_id: '', platform: 'windows', arch: 'any', format: 'msi', product_name: '', product_version: '', product_publisher: '', msi_product_code: '',
};

export default function AgentFleetSoftwarePage() {
  const { can } = useCaps();
  const qc = useQueryClient();
  const catalogue = useQuery({ queryKey: ['fleet', 'software'], queryFn: fleet.listSoftware, retry: false });
  const [meta, setMeta] = useState<SoftwareMeta>(EMPTY);
  const [file, setFile] = useState<File | null>(null);
  const [fileKey, setFileKey] = useState(0);
  const [errors, setErrors] = useState<string[]>([]);

  const upload = useMutation({
    mutationFn: (v: { meta: SoftwareMeta; file: File }) => fleet.uploadSoftware(v.meta, v.file),
    onSuccess: () => { setMeta(EMPTY); setFile(null); setFileKey((k) => k + 1); qc.invalidateQueries({ queryKey: ['fleet', 'software'] }); },
  });
  const set = (k: keyof SoftwareMeta) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setMeta((m) => ({ ...m, [k]: e.target.value }));

  return (
    <FleetShell title="Agent Fleet · Software catalogue"
      subtitle="Approved packages INSTALL_SOFTWARE may install (decision 4). Installing still needs an approved response action per device.">
      <Card title="Packages">
        <QueryState q={catalogue} route={`GET ${ADMIN}/software-packages`} capability={CAP.read}
          pendingWhat="The tenant's published packages with id, platform, version, size, SHA-256 and publisher." />
        {catalogue.data && (!catalogue.data.length ? <Empty message="No packages published." /> : (
          <table className="data">
            <thead><tr><th>Id</th><th>Product</th><th>Publisher</th><th>Build</th><th>Size</th><th>SHA-256</th><th>Published</th></tr></thead>
            <tbody>
              {catalogue.data.map((p) => (
                <tr key={`${p.software_id}/${p.platform}-${p.arch}`}>
                  <td className="mono">{p.software_id}</td>
                  <td>{p.product.name}{p.product.version ? <span className="text-slate-500"> {p.product.version}</span> : null}</td>
                  <td className="text-xs">{p.product.publisher ?? '—'}</td>
                  <td className="mono">{p.platform}-{p.arch} · {p.format}</td>
                  <td className="text-xs">{formatBytes(p.size)}</td>
                  <td className="mono" title={p.sha256}>{shortSha(p.sha256)}</td>
                  <td className="text-xs text-slate-500">{formatTime(p.created_at)}<div>{p.created_by}</div></td>
                </tr>
              ))}
            </tbody>
          </table>
        ))}
      </Card>

      <Card title="Upload a package">
        <Gate allowed={can(CAP.manage)} capability={CAP.manage}>
          <form className="space-y-3" onSubmit={(e) => {
            e.preventDefault();
            const v = validateSoftwareMeta(meta, file ? file.size : null);
            if (!v.ok || !file) { setErrors(v.ok ? ['Choose a file.'] : v.errors); return; }
            setErrors([]);
            upload.mutate({ meta: v.value, file });
          }}>
            <div className="grid grid-cols-4 gap-3">
              <div>
                <label htmlFor="s-id" className={labelCls}>Package id</label>
                <input id="s-id" className={`${input} mono`} value={meta.software_id} onChange={set('software_id')} placeholder="7zip-24.08" />
              </div>
              <div>
                <label htmlFor="s-platform" className={labelCls}>Platform</label>
                <select id="s-platform" className={input} value={meta.platform} onChange={set('platform')}>
                  {PLATFORMS.filter((p) => p !== 'any').map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="s-arch" className={labelCls}>Arch</label>
                <select id="s-arch" className={input} value={meta.arch} onChange={set('arch')}>
                  {ARCHES.map((a) => <option key={a} value={a}>{a}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="s-format" className={labelCls}>Format</label>
                <select id="s-format" className={input} value={meta.format} onChange={set('format')}>
                  {SOFTWARE_FORMATS.map((f) => <option key={f} value={f}>{f}</option>)}
                </select>
              </div>
              <div>
                <label htmlFor="s-name" className={labelCls}>Product name</label>
                <input id="s-name" className={input} value={meta.product_name} onChange={set('product_name')} />
              </div>
              <div>
                <label htmlFor="s-version" className={labelCls}>Product version</label>
                <input id="s-version" className={input} value={meta.product_version} onChange={set('product_version')} />
              </div>
              <div>
                <label htmlFor="s-publisher" className={labelCls}>Publisher</label>
                <input id="s-publisher" className={input} value={meta.product_publisher} onChange={set('product_publisher')}
                  aria-describedby="s-publisher-hint" />
                <p id="s-publisher-hint" className="text-xs text-slate-400 mt-1">Must match software.allowed_publishers in policy.</p>
              </div>
              <div>
                <label htmlFor="s-msi" className={labelCls}>MSI ProductCode</label>
                <input id="s-msi" className={`${input} mono`} value={meta.msi_product_code} onChange={set('msi_product_code')}
                  placeholder="{GUID}" disabled={meta.format !== 'msi'} />
              </div>
              <div className="col-span-4">
                <label htmlFor="s-file" className={labelCls}>Package file</label>
                <input key={fileKey} id="s-file" type="file" className="mt-1 text-sm block" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                {file && <p className="text-xs text-slate-400 mt-1">{file.name} · {formatBytes(file.size)}</p>}
              </div>
            </div>
            <Problems errors={errors} />
            <p className="text-xs text-slate-500">
              Streamed to the artefact store; size and SHA-256 are computed by the server and the signed manifest agents verify is
              generated from them. A published id/platform/arch cannot be replaced. Only tenants listed in
              <span className="mono"> AGENT_SOFTWARE_PUBLISH_TENANTS</span> may upload.
            </p>
            <button type="submit" className={btnPrimary} disabled={upload.isPending}>{upload.isPending ? 'Uploading…' : 'Upload package'}</button>
            {upload.isError && (
              <Notice tone="bad" title={errorStatus(upload.error) === 409 ? 'Already published.' : errorStatus(upload.error) === 403 ? 'Not allowed.' : 'Upload failed.'}>
                {errorMessage(upload.error)}
              </Notice>
            )}
            {upload.data && (
              <Notice tone="good">
                Published <span className="mono">{upload.data.software_id}</span> ({upload.data.platform}-{upload.data.arch}),{' '}
                {formatBytes(upload.data.size)}, SHA-256 <span className="mono">{upload.data.sha256}</span>.
              </Notice>
            )}
          </form>
        </Gate>
      </Card>
    </FleetShell>
  );
}

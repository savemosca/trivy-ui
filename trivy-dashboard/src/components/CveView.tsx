import { useEffect, useMemo, useState } from "react"
import { useSearchParams } from "react-router-dom"
import { ChevronDown, ChevronRight, Download, ExternalLink, Flame, Loader2, Search, ShieldCheck, Wrench, X } from "lucide-react"
import { api, type ReportRef, type VulnerabilityEntry, type VulnerabilityList } from "../api/client"
import { Button } from "./ui/button"
import { useDebounce } from "../hooks/useDebounce"
import { getSeverityBadgeColor } from "../lib/severity"
import { advisoryLinks } from "../lib/advisory"
import { downloadCSV, downloadJSON, exportFilename } from "../lib/export"
import { cn } from "../lib/utils"
import { toast } from "../lib/toast"

interface CveViewProps {
  cluster?: string
  namespace?: string
  onOpenReport: (ref: ReportRef) => void
}

const SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const
const PAGE = 100
const EXPORT_LIMIT = 5000

// Every distinct vulnerability in the selected scope, with the workloads,
// images and packages it affects.
export function CveView({ cluster, namespace, onOpenReport }: CveViewProps) {
  // The filters live in the URL, so a filtered list can be linked to.
  const [searchParams, setSearchParams] = useSearchParams()
  const search = searchParams.get("search") ?? ""
  const severity = searchParams.get("severity") ?? ""
  const fixableOnly = searchParams.get("fixable") === "true"
  const exploitedOnly = searchParams.get("exploited") === "true"
  const image = searchParams.get("image") ?? ""
  const setFilter = (updates: Record<string, string>) => setSearchParams((previous) => {
    const next = new URLSearchParams(previous)
    for (const [key, value] of Object.entries(updates)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    return next
  }, { replace: true })
  const severities = severity ? severity.split(",") : []
  const toggleSeverity = (sev: string) => setFilter({
    severity: sev === "" ? "" : SEVERITIES.filter((other) => (other === sev) !== severities.includes(other)).join(","),
  })
  const [exporting, setExporting] = useState(false)
  const [data, setData] = useState<VulnerabilityList | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const [expanded, setExpanded] = useState<string | null>(null)
  const [visible, setVisible] = useState(PAGE)
  const debouncedSearch = useDebounce(search, 300)

  const filter = useMemo(() => ({
    cluster, namespace, search: debouncedSearch, severity, fixable: fixableOnly, exploited: exploitedOnly, image,
  }), [cluster, namespace, debouncedSearch, severity, fixableOnly, exploitedOnly, image])

  useEffect(() => {
    const controller = new AbortController()
    void Promise.resolve().then(() => {
      setLoading(true)
      setError(undefined)
      setVisible(PAGE)
      api.getVulnerabilities(filter, controller.signal)
        .then(setData)
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load vulnerabilities")
        })
        .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    })
    return () => controller.abort()
  }, [filter])

  const items = useMemo(() => data?.items ?? [], [data])
  const unlisted = SEVERITIES.filter((sev) => data?.summary.severities[sev].unlisted)

  // The page may show only the first ones: an export asks for all of them.
  const exportAll = async (save: (all: VulnerabilityEntry[]) => void) => {
    setExporting(true)
    try {
      const all = data?.truncated ? await api.getVulnerabilities({ ...filter, limit: EXPORT_LIMIT }) : data
      if (all?.truncated) toast(`Only the first ${EXPORT_LIMIT} vulnerabilities were exported.`, "error")
      save(all?.items ?? [])
    } catch (err) {
      toast(err instanceof Error ? err.message : "Export failed", "error")
    } finally {
      setExporting(false)
    }
  }

  const exportRows = (all: VulnerabilityEntry[]) =>
    all.flatMap((item) =>
      item.occurrences.map((o) => ({
        id: item.id, severity: item.severity, exploited: item.exploited, title: item.title, cluster: o.cluster, namespace: o.namespace,
        workload: o.workload, workload_kind: o.workload_kind, image: o.image, package: o.package,
        installed: o.installed, fixed: o.fixed, report: o.report,
      })),
    )

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold">Vulnerabilities</h2>
          <p className="text-sm text-muted-foreground">
            Each vulnerability once, with the workloads and images it affects{namespace ? ` in ${namespace}` : ""}.
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" className="gap-1.5" disabled={!items.length || loading || exporting}
            onClick={() => void exportAll((all) => downloadCSV(exportRows(all), ["id", "severity", "exploited", "title", "cluster", "namespace", "workload", "workload_kind", "image", "package", "installed", "fixed", "report"], exportFilename("vulnerabilities", "csv")))}>
            <Download className="h-4 w-4" />CSV
          </Button>
          <Button variant="outline" size="sm" className="gap-1.5" disabled={!items.length || loading || exporting}
            onClick={() => void exportAll((all) => downloadJSON(all, exportFilename("vulnerabilities", "json")))}>
            <Download className="h-4 w-4" />JSON
          </Button>
        </div>
      </div>

      <div className="flex flex-col lg:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" aria-hidden="true" />
          <input
            type="search"
            aria-label="Search vulnerabilities"
            className="w-full pl-10 pr-3 py-2.5 rounded-xl border bg-background text-sm outline-none focus:ring-2 focus:ring-primary/50"
            placeholder="CVE ID, title, package, workload or image…"
            value={search}
            onChange={(e) => setFilter({ search: e.target.value })}
          />
        </div>
        <div className="flex flex-wrap gap-1" role="group" aria-label="Filters">
          <Button size="sm" variant={exploitedOnly ? "default" : "outline"} className="h-10 text-xs gap-1.5" aria-pressed={exploitedOnly}
            title="Attackers are known to use these: fix them first" onClick={() => setFilter({ exploited: exploitedOnly ? "" : "true" })}>
            <Flame className="h-3.5 w-3.5" />Exploited <Count value={data?.facets.exploited} />
          </Button>
          {["", ...SEVERITIES].map((sev) => (
            <Button key={sev || "all"} size="sm" variant={(sev ? severities.includes(sev) : !severity) ? "default" : "outline"} className="h-10 text-xs gap-1.5 capitalize"
              aria-pressed={sev ? severities.includes(sev) : !severity} onClick={() => toggleSeverity(sev)}>
              {sev || "All"} {sev && <Count value={data?.facets.severities[sev as keyof typeof data.facets.severities]} />}
            </Button>
          ))}
          <Button size="sm" variant={fixableOnly ? "default" : "outline"} className="h-10 text-xs gap-1.5" aria-pressed={fixableOnly}
            onClick={() => setFilter({ fixable: fixableOnly ? "" : "true" })}>
            <Wrench className="h-3.5 w-3.5" />Fixable only <Count value={data?.facets.fixable} />
          </Button>
        </div>
      </div>

      {image && (
        <button onClick={() => setFilter({ image: "" })} aria-label={`Remove the filter on image ${image}`}
          className="inline-flex max-w-full items-center gap-1.5 rounded-lg border bg-muted/50 px-2 py-1 text-xs hover:bg-muted">
          <span className="text-muted-foreground">Image</span><span className="font-mono break-all">{image}</span><X className="h-3.5 w-3.5 flex-shrink-0" />
        </button>
      )}

      <p className="text-sm text-muted-foreground" aria-live="polite">
        {loading ? "Loading…" : data ? `${data.total.toLocaleString()} distinct vulnerabilities${data.truncated ? ` (first ${items.length} shown, an export has all)` : ""}` : ""}
        {unlisted.length > 0 && ` · most ${unlisted.join(", ")} findings are only counted in the reports, not listed`}
      </p>

      {error && <p className="text-sm text-destructive">{error}</p>}
      {data && !data.indexed && (
        <p className="text-sm text-muted-foreground">The CVE index is turned off on this server (CVE_INDEX=false).</p>
      )}
      {loading && !data && (
        <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>
      )}
      {data && items.length === 0 && !loading && (
        <div className="flex flex-col items-center py-12 rounded-2xl border bg-card/50 text-muted-foreground">
          <ShieldCheck className="h-10 w-10 text-green-500 mb-2" />
          No vulnerabilities match
        </div>
      )}

      <ul className="space-y-2">
        {items.slice(0, visible).map((item) => (
          <CveRow key={item.id} item={item} open={expanded === item.id}
            onToggle={() => setExpanded((current) => (current === item.id ? null : item.id))} onOpenReport={onOpenReport} />
        ))}
      </ul>
      {items.length > visible && (
        <div className="flex justify-center">
          <Button variant="outline" size="sm" onClick={() => setVisible((count) => count + PAGE)}>
            Show {Math.min(PAGE, items.length - visible)} more
          </Button>
        </div>
      )}
    </div>
  )
}

function Count({ value }: { value?: number }) {
  return value === undefined ? null : <span className="tabular-nums opacity-60">{value.toLocaleString()}</span>
}

function CveRow({ item, open, onToggle, onOpenReport }: { item: VulnerabilityEntry; open: boolean; onToggle: () => void; onOpenReport: (ref: ReportRef) => void }) {
  const panelId = `cve-${item.id}`
  return (
    <li className="rounded-xl border bg-card">
      <button onClick={onToggle} aria-expanded={open} aria-controls={panelId}
        className="w-full text-left p-3 flex items-start gap-3 hover:bg-muted/40 rounded-xl focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/50">
        {open ? <ChevronDown className="h-4 w-4 mt-0.5 flex-shrink-0" /> : <ChevronRight className="h-4 w-4 mt-0.5 flex-shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={cn("text-[10px] font-bold uppercase px-1.5 py-0.5 rounded", getSeverityBadgeColor(item.severity))}>{item.severity}</span>
            <span className="font-mono text-sm font-semibold">{item.id}</span>
            {item.exploited && (
              <span className="inline-flex items-center gap-1 rounded bg-red-600 px-1.5 py-0.5 text-[10px] font-semibold text-white">
                <Flame className="h-3 w-3" aria-hidden="true" />exploited
              </span>
            )}
            {item.fixable
              ? <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-green-500/10 text-green-700 dark:text-green-400">fix available</span>
              : <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-muted text-muted-foreground">no fix yet</span>}
          </div>
          {item.title && <p className="text-sm text-muted-foreground truncate mt-0.5">{item.title}</p>}
          <p className="text-xs text-muted-foreground mt-0.5">
            {item.workloads} workload{item.workloads === 1 ? "" : "s"} · {item.images} image{item.images === 1 ? "" : "s"} · {item.packages.join(", ")}
          </p>
        </div>
      </button>
      {open && (
        <div id={panelId} role="region" aria-label={`${item.id} details`} className="border-t px-3 pb-3 pt-2 space-y-2">
          <div className="flex flex-wrap gap-3 text-xs">
            {advisoryLinks(item.id).map((link) => (
              <a key={link.url} href={link.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary hover:underline">
                <ExternalLink className="h-3 w-3" />{link.label}
              </a>
            ))}
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-muted-foreground text-left">
                <tr><th className="py-1 pr-3 font-medium">Workload</th><th className="py-1 pr-3 font-medium">Image</th><th className="py-1 pr-3 font-medium">Package</th><th className="py-1 font-medium">Upgrade</th></tr>
              </thead>
              <tbody>
                {item.occurrences.map((o, index) => (
                  <tr key={`${o.report}-${o.package}-${index}`} className="border-t">
                    <td className="py-1.5 pr-3">
                      <button className="text-left hover:underline text-primary" onClick={() => onOpenReport({ cluster: o.cluster, namespace: o.namespace, type: o.report_type, name: o.report })}>
                        {o.namespace}/{o.workload}
                      </button>
                    </td>
                    <td className="py-1.5 pr-3 font-mono break-all">{o.image}</td>
                    <td className="py-1.5 pr-3 font-mono">{o.package}</td>
                    <td className="py-1.5 font-mono whitespace-nowrap">
                      {o.installed} {o.fixed ? <>→ <span className="text-green-700 dark:text-green-400">{o.fixed}</span></> : <span className="text-muted-foreground">(no fix)</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </li>
  )
}

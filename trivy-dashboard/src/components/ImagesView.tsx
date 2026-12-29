import { useEffect, useState } from "react"
import { useSearchParams } from "react-router-dom"
import { Download, Flame, Loader2, Search, ShieldCheck } from "lucide-react"
import { api, type ImageEntry, type ReportRef } from "../api/client"
import { Button } from "./ui/button"
import { useDebounce } from "../hooks/useDebounce"
import { downloadCSV, exportFilename } from "../lib/export"
import { scanAge } from "../lib/utils"

interface ImagesViewProps {
  cluster?: string
  namespace?: string
  onOpenReport: (ref: ReportRef) => void
  onSelectView: (view: string, filters?: Record<string, string>) => void
}

const SORTS = [
  { key: "", label: "Most severe" },
  { key: "fixable", label: "Most to gain from an update" },
] as const

const PILLS = [
  { key: "critical", label: "CRIT", className: "bg-red-100 dark:bg-red-950/50 text-red-700 dark:text-red-400" },
  { key: "high", label: "HIGH", className: "bg-orange-100 dark:bg-orange-950/50 text-orange-700 dark:text-orange-400" },
  { key: "medium", label: "MED", className: "bg-yellow-100 dark:bg-yellow-950/50 text-yellow-700 dark:text-yellow-400" },
  { key: "low", label: "LOW", className: "bg-blue-100 dark:bg-blue-950/50 text-blue-700 dark:text-blue-400" },
  { key: "unknown", label: "UNK", className: "bg-slate-100 dark:bg-slate-800/60 text-slate-600 dark:text-slate-300" },
] as const

// Each image once, however many workloads run it: which image to rebuild.
export function ImagesView({ cluster, namespace, onOpenReport, onSelectView }: ImagesViewProps) {
  const [searchParams, setSearchParams] = useSearchParams()
  const search = searchParams.get("search") ?? ""
  const sort = searchParams.get("sort") ?? ""
  const setFilter = (key: string, value: string) => setSearchParams((previous) => {
    const next = new URLSearchParams(previous)
    if (value) next.set(key, value)
    else next.delete(key)
    return next
  }, { replace: true })
  const [items, setItems] = useState<ImageEntry[] | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string>()
  const debouncedSearch = useDebounce(search, 300)

  useEffect(() => {
    const controller = new AbortController()
    void Promise.resolve().then(() => {
      setLoading(true)
      setError(undefined)
      api.getImages({ cluster, namespace, search: debouncedSearch, sort }, controller.signal)
        .then((data) => setItems(data.items))
        .catch((err) => {
          if (!(err instanceof Error && err.name === "AbortError")) setError(err instanceof Error ? err.message : "Failed to load images")
        })
        .finally(() => { if (!controller.signal.aborted) setLoading(false) })
    })
    return () => controller.abort()
  }, [cluster, namespace, debouncedSearch, sort])

  const exportCSV = () => downloadCSV(
    (items ?? []).map((item) => ({
      image: item.image, digest: item.digest, exploited: item.cves?.exploited, critical_cves: item.cves?.severities.critical ?? 0,
      high_cves: item.cves?.severities.high ?? 0, fixable_cves: item.cves?.fixable, critical: item.critical, high: item.high, medium: item.medium, low: item.low,
      unknown: item.unknown, fixable_critical: item.fixable_critical, fixable_high: item.fixable_high,
      workloads: item.workloads.map((w) => `${w.namespace}/${w.name}`).join(" "), scanned_at: item.scanned_at,
    })),
    ["image", "digest", "exploited", "critical_cves", "high_cves", "fixable_cves", "critical", "high", "medium", "low", "unknown", "fixable_critical", "fixable_high", "workloads", "scanned_at"],
    exportFilename("images", "csv"),
  )

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-2xl font-bold">Images</h2>
          <p className="text-sm text-muted-foreground">Distinct vulnerabilities in each image, however many packages have them or workloads run it. Dashed: findings, one for each package, that the report mostly counts without listing.</p>
        </div>
        <Button variant="outline" size="sm" className="gap-1.5" disabled={!items?.length} onClick={exportCSV}>
          <Download className="h-4 w-4" />CSV
        </Button>
      </div>
      <div className="flex flex-col lg:flex-row gap-3">
      <div className="relative flex-1">
        <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" aria-hidden="true" />
        <input
          type="search"
          aria-label="Search images"
          className="w-full pl-10 pr-3 py-2.5 rounded-xl border bg-background text-sm outline-none focus:ring-2 focus:ring-primary/50"
          placeholder="Image, workload or namespace…"
          value={search}
          onChange={(e) => setFilter("search", e.target.value)}
        />
      </div>
        <div className="flex flex-wrap gap-1" role="group" aria-label="Order">
          {SORTS.map((option) => (
            <Button key={option.key} size="sm" variant={sort === option.key ? "default" : "outline"} className="h-10 text-xs"
              aria-pressed={sort === option.key} onClick={() => setFilter("sort", option.key)}>{option.label}</Button>
          ))}
        </div>
      </div>
      <p className="text-sm text-muted-foreground" aria-live="polite">
        {loading ? "Loading…" : items ? `${items.length} images` : ""}
      </p>
      {error && <p className="text-sm text-destructive">{error}</p>}
      {loading && !items && <div className="flex justify-center py-12"><Loader2 className="h-8 w-8 animate-spin text-muted-foreground" /></div>}
      {items && items.length === 0 && !loading && (
        <div className="flex flex-col items-center py-12 rounded-2xl border bg-card/50 text-muted-foreground">
          <ShieldCheck className="h-10 w-10 text-green-500 mb-2" />No images match
        </div>
      )}
      <ul className="space-y-2">
        {(items ?? []).map((item) => {
          const fixable = item.cves ? item.cves.fixable : item.fixable_critical + item.fixable_high
          const openCves = (filters: Record<string, string>) => onSelectView("cves", { image: item.image, ...filters })
          const age = scanAge(item.scanned_at)
          return (
            <li key={`${item.image}@${item.digest ?? ""}`} className="rounded-xl border bg-card p-3 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-sm font-semibold break-all">{item.image}</span>
                {item.digest && <span className="font-mono text-[10px] text-muted-foreground" title={item.digest}>{item.digest.slice(0, 19)}</span>}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                {(item.cves?.exploited ?? 0) > 0 && (
                  <button onClick={() => openCves({ exploited: "true" })}
                    className="inline-flex items-center gap-1 rounded-full bg-red-600 px-1.5 py-0.5 text-xs font-medium text-white hover:underline">
                    <Flame className="h-3 w-3" aria-hidden="true" />{item.cves!.exploited} exploited
                  </button>
                )}
                {PILLS.map((pill) => {
                  if (item[pill.key] === 0) return null
                  const listed = item.cves?.severities[pill.key] ?? 0
                  const className = `inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full text-xs font-medium ${pill.className}`
                  const label = <span className="text-[9px] font-bold opacity-75">{pill.label}</span>
                  const findings = `${item[pill.key].toLocaleString()} findings: one for each package`
                  // The report counts these without listing them.
                  if (listed === 0 || item.cves?.unlisted?.includes(pill.key)) return <span key={pill.key} className={`${className} border border-dashed border-current`} title={`${findings}, most not listed in the report`}>{item[pill.key]} {label}</span>
                  return (
                    <button key={pill.key} className={`${className} hover:underline`} title={findings} onClick={() => openCves({ severity: pill.key })}>
                      {listed}{item.cves?.partial?.includes(pill.key) ? "+" : ""} {label}
                    </button>
                  )
                })}
                {fixable > 0 && (item.cves
                  ? <button className="text-xs font-medium text-green-700 dark:text-green-400 hover:underline" onClick={() => openCves({ fixable: "true", severity: "critical,high" })}>{fixable} critical/high with a fix</button>
                  : <span className="text-xs text-muted-foreground">{fixable} Critical/High fixable</span>)}
                {age && <span className={`text-xs ${age.stale ? "text-amber-600 dark:text-amber-400" : "text-muted-foreground"}`}>scanned {age.label}</span>}
              </div>
              <div className="flex flex-wrap gap-1.5">
                {item.workloads.map((workload) => (
                  <button
                    key={`${workload.namespace}/${workload.name}`}
                    className="text-xs px-2 py-1 rounded-lg border bg-background hover:bg-muted"
                    onClick={() => onOpenReport(workload.report)}
                    title={workload.kind ? `${workload.kind} ${workload.namespace}/${workload.name}` : undefined}
                  >
                    {workload.namespace}/{workload.name}
                  </button>
                ))}
              </div>
            </li>
          )
        })}
      </ul>
    </div>
  )
}

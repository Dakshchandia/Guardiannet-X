import type { ScanStage } from '../types/api'

const STAGES: { id: ScanStage; label: string }[] = [
  { id: 'DISCOVER',  label: 'DISCOVER'  },
  { id: 'ASSESS',    label: 'ASSESS'    },
  { id: 'CORRELATE', label: 'CORRELATE' },
  { id: 'PREDICT',   label: 'PREDICT'   },
  { id: 'COMPLETED', label: 'SIMULATE'  },
  { id: 'COMPLETED', label: 'REMEDIATE' },
  { id: 'COMPLETED', label: 'VERIFY'    },
]

const ORDER: Record<string, number> = {
  DISCOVER: 0, ASSESS: 1, CORRELATE: 2,
  PREDICT: 3, COMPLETED: 6, FAILED: 0,
}

interface Props { stage: ScanStage; pct: number; running: boolean }

export default function PipelineStepper({ stage, pct, running }: Props) {
  const activeIdx = ORDER[stage] ?? 0

  return (
    <div className="flex flex-col gap-1 w-full">
      <div className="flex items-center gap-0">
        {STAGES.map(({ label }, i) => {
          const done    = stage === 'COMPLETED' || i < activeIdx
          const active  = running && i === activeIdx
          const future  = !done && !active
          return (
            <div key={label} className="flex items-center flex-1">
              <div className="flex flex-col items-center flex-1">
                <div className={`w-2.5 h-2.5 rounded-full border-2 transition-all duration-300 ${
                  done   ? 'bg-emerald border-emerald'   :
                  active ? 'bg-cyan border-cyan animate-pulse' :
                  'bg-transparent border-muted'
                }`} />
                <span className={`text-[9px] mt-0.5 font-bold tracking-widest ${
                  done   ? 'text-emerald' :
                  active ? 'text-cyan'    :
                  'text-subtext'
                }`}>{label}</span>
              </div>
              {i < STAGES.length - 1 && (
                <div className={`h-px flex-1 mx-1 transition-all duration-500 ${
                  i < activeIdx || stage === 'COMPLETED' ? 'bg-emerald' : 'bg-border'
                }`} />
              )}
            </div>
          )
        })}
      </div>
      {/* Progress bar */}
      <div className="relative h-1 bg-border rounded-full overflow-hidden">
        <div
          className={`absolute inset-y-0 left-0 rounded-full transition-all duration-700 ${
            stage === 'FAILED' ? 'bg-crimson' :
            stage === 'COMPLETED' ? 'bg-emerald' :
            'bg-cyan'
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  )
}

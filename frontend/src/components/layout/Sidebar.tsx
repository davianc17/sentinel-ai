
import {
  Shield,
  LayoutDashboard,
  ShieldAlert,
  Search,
  GitMerge,
  Server,
  Settings,
  Cpu,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { NavLink } from 'react-router-dom'
import { api } from '../../services/api'
import type { AIHealthResponse } from '../../types/security'

const navigation = [
  { name: 'Overview', path: '/', icon: LayoutDashboard },
  { name: 'Alerts', path: '/alerts', icon: ShieldAlert },
  { name: 'Investigations', path: '/investigations', icon: Search },
  { name: 'Correlations', path: '/correlations', icon: GitMerge },
  { name: 'Assets', path: '/assets', icon: Server },
  { name: 'Settings', path: '/settings', icon: Settings },
]

export default function Sidebar() {
  const [aiHealth, setAIHealth] = useState<AIHealthResponse | null>(null)
  const [loadingAI, setLoadingAI] = useState(true)

  useEffect(() => {
    let active = true

    api.getAIHealth()
      .then(status => {
        if (active) setAIHealth(status)
      })
      .catch(() => {
        if (active) setAIHealth(null)
      })
      .finally(() => {
        if (active) setLoadingAI(false)
      })

    return () => {
      active = false
    }
  }, [])

  const engineLabel = loadingAI
    ? 'Checking local AI...'
    : aiHealth
      ? `${aiHealth.provider} · ${aiHealth.model}`
      : 'AI status unavailable'

  const statusLabel = loadingAI
    ? 'Checking availability'
    : aiHealth
      ? aiHealth.status.replaceAll('_', ' ')
      : 'Unavailable'

  return (
    <aside className="fixed inset-y-0 left-0 flex w-64 flex-col border-r border-slate-800 bg-[#0d1524]">
      <div className="flex items-center gap-3 px-6 py-7">
        <div className="rounded-xl bg-cyan-500/10 p-2.5">
          <Shield className="h-7 w-7 text-cyan-400" />
        </div>

        <div>
          <h1 className="text-xl font-bold tracking-widest text-white">
            SENTINEL
          </h1>
          <p className="text-[10px] uppercase tracking-widest text-slate-500">
            Security Operations
          </p>
        </div>
      </div>

      <div className="px-6 pb-3 pt-5 text-xs font-semibold uppercase tracking-wider text-slate-500">
        Workspace
      </div>

      <nav className="flex-1 space-y-1 px-3">
        {navigation.map(({ name, path, icon: Icon }) => (
          <NavLink
            key={path}
            to={path}
            end={path === '/'}
            className={({ isActive }) =>
              `flex items-center gap-3 rounded-lg px-4 py-3 text-sm font-medium transition-colors ${
                isActive
                  ? 'bg-cyan-500/10 text-cyan-400'
                  : 'text-slate-400 hover:bg-slate-800 hover:text-white'
              }`
            }
          >
            <Icon size={19} />
            {name}
          </NavLink>
        ))}
      </nav>

      <div className="m-4 rounded-xl border border-slate-800 bg-slate-900/50 p-4">
        <div className="flex items-center gap-2 text-sm font-medium text-slate-200">
          <Cpu size={16} className="text-cyan-400" />
          Local AI Engine
        </div>
        <p className="mt-2 break-words text-xs capitalize text-slate-400">
          {engineLabel}
        </p>
        <p className="mt-1 text-xs capitalize text-slate-500">
          {statusLabel}
        </p>
      </div>

      <div className="border-t border-slate-800 px-6 py-4 text-xs text-slate-600">
        Sentinel AI · v0.1.0
      </div>
    </aside>
  )
}

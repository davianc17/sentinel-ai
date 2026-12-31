
import { Outlet } from 'react-router-dom'
import { Bell, ShieldCheck } from 'lucide-react'
import Sidebar from './Sidebar'

export default function AppLayout() {
  return (
    <div className="min-h-screen bg-[#080e19]">
      <Sidebar />

      <div className="ml-64">
        <header className="flex min-h-16 flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-[#0d1524] px-6 py-3 sm:px-8">
          <div className="flex items-center gap-2 text-sm text-slate-300">
            <ShieldCheck size={18} className="shrink-0 text-cyan-400" />
            <span>Sentinel Security Operations Center</span>
          </div>

          <div className="flex shrink-0 items-center gap-4">
            <span className="whitespace-nowrap rounded-full border border-cyan-500/20 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-400">
              Lab Environment
            </span>

            <Bell size={19} className="text-slate-500" />

            <div className="flex h-9 w-9 items-center justify-center rounded-full bg-slate-800 text-sm font-semibold text-cyan-400">
              SA
            </div>
          </div>
        </header>

        <main className="p-8">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

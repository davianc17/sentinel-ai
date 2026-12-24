
import { Outlet } from 'react-router-dom'
import { Bell, ShieldCheck } from 'lucide-react'
import Sidebar from './Sidebar'

export default function AppLayout() {
  return (
    <div className="min-h-screen bg-[#080e19]">
      <Sidebar />

      <div className="ml-64">
        <header className="flex h-16 items-center justify-between border-b border-slate-800 bg-[#0d1524] px-8">
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <ShieldCheck size={18} className="text-cyan-400" />
            Sentinel Security Operations Center
          </div>

          <div className="flex items-center gap-5">
            <span className="rounded-full border border-cyan-500/20 bg-cyan-500/10 px-3 py-1 text-xs text-cyan-400">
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

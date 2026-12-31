
import {
  BrowserRouter,
  Routes,
  Route,
} from 'react-router-dom'

import AppLayout from './components/layout/AppLayout'
import Dashboard from './pages/Dashboard'
import Alerts from './pages/Alerts'
import AlertInvestigation from './pages/AlertInvestigation'
import Investigations from './pages/Investigations'
import Correlations from './pages/Correlations'
import Assets from './pages/Assets'
import Settings from './pages/Settings'

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route element={<AppLayout />}>
          <Route index element={<Dashboard />} />
          <Route path="alerts" element={<Alerts />} />
          <Route
            path="alerts/:id"
            element={<AlertInvestigation />}
          />
          <Route
            path="investigations"
            element={<Investigations />}
          />
          <Route path="correlations" element={<Correlations />} />
          <Route path="assets" element={<Assets />} />
          <Route path="settings" element={<Settings />} />
        </Route>
      </Routes>
    </BrowserRouter>
  )
}

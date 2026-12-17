import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import AppLayout from './components/AppLayout'
import { ModelPriceProvider } from './components/ModelPriceProvider'
import AutoPage from './pages/AutoPage'
import BenchmarkPage from './pages/BenchmarkPage'
import ContainersPage from './pages/ContainersPage'
import ExploitPage from './pages/ExploitPage'
import JobDetailPage from './pages/JobDetailPage'
import JobsPage from './pages/JobsPage'
import VulnsPage from './pages/VulnsPage'
import SettingsPage from './pages/SettingsPage'

export default function App() {
  return (
    <BrowserRouter>
      <ModelPriceProvider>
      <Routes>
        <Route element={<AppLayout />}>
          <Route path="/" element={<VulnsPage />} />
          <Route path="/vulns/:id" element={<VulnsPage />} />
          <Route path="/auto" element={<AutoPage />} />
          <Route path="/benchmark" element={<BenchmarkPage />} />
          <Route path="/containers" element={<ContainersPage />} />
          <Route path="/jobs" element={<JobsPage />} />
          <Route path="/jobs/:id" element={<JobDetailPage />} />
          <Route path="/exploit" element={<ExploitPage />} />
          <Route path="/settings" element={<SettingsPage />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
      </ModelPriceProvider>
    </BrowserRouter>
  )
}

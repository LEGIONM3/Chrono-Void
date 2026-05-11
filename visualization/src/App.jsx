import React, { useState } from 'react'
import { AttackProvider } from './context/AttackContext'
import Sidebar from './components/Sidebar/Sidebar'
import TopBar from './components/TopBar/TopBar'
import ToastContainer from './components/Notifications/Toast'
import Dashboard from './components/pages/Dashboard'
import AttackCenter from './components/pages/AttackCenter'
import DefenseGrid from './components/pages/DefenseGrid'
import SystemCore from './components/pages/SystemCore'
import SystemLogs from './components/pages/SystemLogs'

const PAGE_TITLES = {
  'dashboard':     'Dashboard',
  'attack-center': 'Attack Center',
  'defense-grid':  'Defense Grid',
  'system-core':   'System Core',
  'system-logs':   'System Logs',
}

function AppContent() {
  const [page, setPage] = useState('dashboard')

  const renderPage = () => {
    switch (page) {
      case 'dashboard':     return <Dashboard onNavigate={setPage} />
      case 'attack-center': return <AttackCenter />
      case 'defense-grid':  return <DefenseGrid />
      case 'system-core':   return <SystemCore />
      case 'system-logs':   return <SystemLogs />
      default:              return <Dashboard onNavigate={setPage} />
    }
  }

  return (
    <div className="app-layout">
      <Sidebar currentPage={page} onNavigate={setPage} />
      <div className="main-area">
        <TopBar currentPage={PAGE_TITLES[page]} />
        <main className="page-content">
          {renderPage()}
        </main>
      </div>
      <ToastContainer />
    </div>
  )
}

export default function App() {
  return (
    <AttackProvider>
      <AppContent />
    </AttackProvider>
  )
}

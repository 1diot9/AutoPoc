import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { GlobalVulnSearch } from '@/components/GlobalVulnSearch'
import { Separator } from '@/components/ui/separator'

const NAV = [
  { to: '/', label: '漏洞列表', end: true },
  { to: '/auto', label: '自动模式', end: false },
  { to: '/benchmark', label: '跑分', end: false },
  { to: '/exploit', label: '漏洞利用', end: false },
  { to: '/containers', label: '容器监控', end: false },
  { to: '/jobs', label: '任务列表', end: false },
  { to: '/settings', label: '设置', end: false },
]

export default function AppLayout() {
  const { pathname } = useLocation()
  // 漏洞列表页占满宽度，不限制 max-w；容器监控用较宽布局
  const isVulns = pathname === '/' || pathname.startsWith('/vulns')
  const isContainers = pathname.startsWith('/containers')
  const isExploit = pathname.startsWith('/exploit')

  return (
    <div className="flex flex-col min-h-screen bg-background text-foreground">
      {/* 顶栏 */}
      <header className="sticky top-0 z-40 shrink-0 border-b border-border bg-background/95 backdrop-blur">
        <div className="px-4 py-2.5 flex items-center justify-between gap-4">
          <NavLink to="/" className="text-foreground no-underline flex items-baseline gap-2">
            <span className="text-xl font-bold tracking-tight">
              Auto<span className="text-primary">Poc</span>
            </span>
            <span className="text-xs text-muted-foreground hidden sm:inline">
              Java / Node.js / Python 漏洞建档 · Docker 靶场 · POC / Nuclei
            </span>
          </NavLink>
          <div className="flex items-center gap-2">
            <GlobalVulnSearch />
            <nav className="flex items-center gap-1">
              {NAV.map(({ to, label, end }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={end}
                  className={({ isActive }) =>
                    `px-3 py-1.5 rounded-md text-sm transition-colors ${
                      isActive
                        ? 'bg-muted text-foreground font-medium'
                        : 'text-muted-foreground hover:text-foreground hover:bg-muted/60'
                    }`
                  }
                >
                  {label}
                </NavLink>
              ))}
            </nav>
          </div>
        </div>
        <Separator />
      </header>

      {/* 内容区 */}
      <div
        className={`flex-1 min-h-0 ${
          isVulns || isExploit
            ? ''
            : isContainers
              ? 'w-full px-4 py-5'
              : 'max-w-5xl w-full mx-auto px-4 py-5'
        }`}
      >
        <Outlet />
      </div>
    </div>
  )
}

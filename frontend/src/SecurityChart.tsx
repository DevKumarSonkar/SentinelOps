import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

type Point = { day: string; score: number }

export default function SecurityChart({ data }: { data: Point[] }) {
  if (!data.length) return <div className="chart-loading">Complete a scan to build a real trend.</div>

  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={data} margin={{ top: 15, right: 5, left: -22, bottom: 0 }}>
        <defs>
          <linearGradient id="scoreFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#18c9d2" stopOpacity={0.22} />
            <stop offset="100%" stopColor="#18c9d2" stopOpacity={0} />
          </linearGradient>
        </defs>
        <CartesianGrid stroke="#1b2635" vertical={false} />
        <XAxis dataKey="day" axisLine={false} tickLine={false} tick={{ fill: '#718096', fontSize: 11 }} />
        <YAxis domain={[0, 100]} axisLine={false} tickLine={false} tick={{ fill: '#718096', fontSize: 11 }} />
        <Tooltip contentStyle={{ background: '#111a27', border: '1px solid #273447', borderRadius: 8, color: '#e7edf4' }} />
        <Area type="monotone" dataKey="score" stroke="#18c9d2" strokeWidth={2} fill="url(#scoreFill)" />
      </AreaChart>
    </ResponsiveContainer>
  )
}

import type { ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Clock, ShieldAlert, XCircle } from 'lucide-react';

export function Panel({
  children,
  className = '',
}: {
  children: ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`bg-[#0e1628] border border-[#22324f] rounded-xl ${className}`}
    >
      {children}
    </div>
  );
}

export function PanelHeader({
  title,
  subtitle,
  action,
}: {
  title: string;
  subtitle?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-3 px-6 py-4 border-b border-[#1c2a44]">
      <div className="min-w-0">
        <h3 className="text-[17px] font-semibold text-white leading-snug tracking-tight">{title}</h3>
        {subtitle && (
          <p className="text-sm text-slate-400 mt-1 leading-relaxed">{subtitle}</p>
        )}
      </div>
      {action && <div className="shrink-0 flex items-center gap-2">{action}</div>}
    </div>
  );
}

export function KpiTile({
  label,
  value,
  meta,
  tone = 'default',
  icon,
}: {
  label: string;
  value: string | number;
  meta?: string;
  tone?: 'default' | 'good' | 'warn' | 'critical' | 'accent';
  icon?: ReactNode;
}) {
  const valueTone =
    tone === 'critical'
      ? 'text-rose-400'
      : tone === 'warn'
      ? 'text-amber-400'
      : tone === 'good'
      ? 'text-emerald-400'
      : tone === 'accent'
      ? 'text-cyan-400'
      : 'text-white';

  return (
    <div className="bg-[#0e1628] border border-[#22324f] rounded-xl p-5 flex flex-col justify-between min-h-[126px] transition-colors hover:border-[#324a73]">
      <div className="flex items-start justify-between gap-2">
        <span className="text-sm font-medium text-slate-300 leading-snug">{label}</span>
        {icon && <span className="text-slate-400 shrink-0">{icon}</span>}
      </div>
      <div className={`text-3xl font-bold font-mono tabular-nums tracking-tight mt-3 ${valueTone}`}>
        {value}
      </div>
      {meta && (
        <div className="text-[13px] text-slate-400 mt-1.5 truncate">{meta}</div>
      )}
    </div>
  );
}

/**
 * Semantic state indicator always pairing color with an explicit icon and label.
 */
export function StatusText({ status }: { status: string }) {
  const s = status.toUpperCase();
  let color = 'text-slate-300';
  let Icon = Clock;

  if (
    ['ACTIVE', 'APPROVED', 'COMPLIANT', 'HEALTHY', 'CONNECTED', 'LIVE', 'RECORDED', 'ALLOWED', 'COMPLETED', 'LOW', 'SUPPORTED'].includes(s)
  ) {
    color = 'text-emerald-400';
    Icon = CheckCircle2;
  } else if (
    ['PENDING', 'PAUSED', 'DUE SOON', 'ATTENTION', 'MEDIUM', 'FLAGGED', 'TEMPORARY', 'FAILOVER', 'DEGRADED', 'INVESTIGATING', 'AWAITING APPROVAL', 'EOSL SOON'].includes(s)
  ) {
    color = 'text-amber-400';
    Icon = AlertTriangle;
  } else if (
    ['HIGH', 'DORMANT', 'EXPIRED', 'OPEN'].includes(s)
  ) {
    color = 'text-orange-400';
    Icon = ShieldAlert;
  } else if (
    ['CRITICAL', 'FAILED', 'REJECTED', 'REVOKED', 'BLOCKED', 'UNAUTHORIZED', 'NON-COMPLIANT', 'DISABLED', 'TERMINATED', 'UNSUPPORTED', 'BYPASS RISK'].includes(s)
  ) {
    color = 'text-rose-400';
    Icon = XCircle;
  }

  return (
    <span className={`inline-flex items-center gap-1.5 text-[13px] font-medium whitespace-nowrap ${color}`}>
      <Icon size={15} className="shrink-0" />
      <span>{status}</span>
    </span>
  );
}

export function TabStrip<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: ReadonlyArray<{ id: T; label: string; count?: number }>;
  active: T;
  onChange: (id: T) => void;
}) {
  return (
    <div className="flex items-center gap-1 overflow-x-auto pb-0.5 bg-[#0b1222] border border-[#1f2f4d] rounded-lg p-1.5 w-fit max-w-full">
      {tabs.map((tab) => {
        const isActive = tab.id === active;
        return (
          <button
            key={tab.id}
            type="button"
            onClick={() => onChange(tab.id)}
            className={`px-3.5 py-2 text-sm font-medium rounded-md whitespace-nowrap shrink-0 transition-colors flex items-center gap-2 cursor-pointer ${
              isActive
                ? 'bg-[#1d2e4e] text-white'
                : 'text-slate-400 hover:text-slate-100 hover:bg-[#131e33]'
            }`}
          >
            <span>{tab.label}</span>
            {tab.count !== undefined && (
              <span className="font-mono text-xs tabular-nums text-slate-300">
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function ModalShell({
  open,
  title,
  subtitle,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-[2px] p-4">
      <div className="bg-[#0e1628] border border-[#2a3f63] rounded-xl w-full max-w-lg shadow-2xl overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-[#1e2d48]">
          <div>
            <h3 className="text-lg font-semibold text-white">{title}</h3>
            {subtitle && <p className="text-sm text-slate-400 mt-1">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-white px-2.5 py-1.5 text-sm rounded-md hover:bg-[#1a2842] cursor-pointer"
          >
            Close
          </button>
        </div>
        <div className="p-6 max-h-[80vh] overflow-y-auto">{children}</div>
      </div>
    </div>
  );
}

export function ToastBanner({
  message,
  tone = 'info',
  onDismiss,
}: {
  message: string | null;
  tone?: 'info' | 'success' | 'error';
  onDismiss: () => void;
}) {
  if (!message) return null;
  const cls =
    tone === 'error'
      ? 'bg-rose-950/95 border-rose-700 text-rose-100'
      : tone === 'success'
      ? 'bg-emerald-950/95 border-emerald-700 text-emerald-100'
      : 'bg-[#152238] border-[#2d4670] text-slate-100';

  return (
    <div className={`fixed bottom-5 right-5 z-50 border rounded-lg px-5 py-3.5 text-sm font-medium shadow-xl flex items-center gap-4 max-w-md no-print ${cls}`}>
      <span>{message}</span>
      <button
        type="button"
        onClick={onDismiss}
        className="text-slate-300 hover:text-white text-sm shrink-0 cursor-pointer"
      >
        Dismiss
      </button>
    </div>
  );
}

export function DetailDrawer({
  open,
  title,
  subtitle,
  eyebrow,
  onClose,
  footer,
  children,
}: {
  open: boolean;
  title: string;
  subtitle?: string;
  eyebrow?: string;
  onClose: () => void;
  footer?: ReactNode;
  children: ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end no-print">
      <div
        className="fixed inset-0 bg-black/65 backdrop-blur-[1px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="drawer-enter relative w-full max-w-xl bg-[#0d1424] border-l border-[#263a5e] h-full flex flex-col shadow-2xl"
      >
        <div className="px-6 py-5 border-b border-[#1b2a44] flex items-start justify-between gap-4 shrink-0">
          <div className="min-w-0">
            {eyebrow && <div className="text-xs font-medium text-cyan-400 mb-1">{eyebrow}</div>}
            <h3 className="text-lg font-semibold text-white truncate">{title}</h3>
            {subtitle && <p className="text-sm font-mono text-slate-400 mt-0.5 truncate">{subtitle}</p>}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 text-sm text-slate-300 hover:text-white rounded-md hover:bg-[#19253d] shrink-0 cursor-pointer"
          >
            Close
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-6 space-y-4 text-sm">{children}</div>
        {footer && (
          <div className="px-6 py-4 border-t border-[#1b2a44] bg-[#0a101d] flex flex-wrap items-center justify-end gap-2 shrink-0">
            {footer}
          </div>
        )}
      </aside>
    </div>
  );
}

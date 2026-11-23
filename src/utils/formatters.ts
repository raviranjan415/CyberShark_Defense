// CyberShark utility formatters for technical SOC identifiers

export function formatTimestamp(isoString: string): string {
  if (!isoString) return '--:--:--.---';
  try {
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return isoString;
    return d.toISOString().replace('T', ' ').replace('Z', ' UTC');
  } catch {
    return isoString;
  }
}

export function formatTimeOnly(isoString: string): string {
  if (!isoString) return '--:--:--';
  try {
    const d = new Date(isoString);
    if (isNaN(d.getTime())) return isoString;
    const hours = d.getHours().toString().padStart(2, '0');
    const minutes = d.getMinutes().toString().padStart(2, '0');
    const seconds = d.getSeconds().toString().padStart(2, '0');
    const ms = d.getMilliseconds().toString().padStart(3, '0');
    return `${hours}:${minutes}:${seconds}.${ms}`;
  } catch {
    return isoString;
  }
}

export function formatEps(eps: number): string {
  if (eps >= 1000000) {
    return (eps / 1000000).toFixed(2) + 'M EPS';
  }
  if (eps >= 1000) {
    return (eps / 1000).toFixed(1) + 'k EPS';
  }
  return eps.toLocaleString() + ' EPS';
}

export function formatNumber(num: number): string {
  return num.toLocaleString();
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

export function truncateHash(hash: string, start = 8, end = 6): string {
  if (!hash || hash.length <= start + end) return hash;
  return `${hash.slice(0, start)}...${hash.slice(-end)}`;
}

export function getSeverityColor(severity: string) {
  switch (severity?.toLowerCase()) {
    case 'critical':
      return {
        bg: 'bg-red-500/10',
        border: 'border-red-500/30',
        text: 'text-red-400',
        badge: 'bg-red-950/60 text-red-300 border-red-800/80',
        dot: 'bg-red-500',
      };
    case 'high':
      return {
        bg: 'bg-orange-500/10',
        border: 'border-orange-500/30',
        text: 'text-orange-400',
        badge: 'bg-orange-950/60 text-orange-300 border-orange-800/80',
        dot: 'bg-orange-500',
      };
    case 'medium':
      return {
        bg: 'bg-amber-500/10',
        border: 'border-amber-500/30',
        text: 'text-amber-400',
        badge: 'bg-amber-950/60 text-amber-300 border-amber-800/80',
        dot: 'bg-amber-500',
      };
    case 'low':
      return {
        bg: 'bg-emerald-500/10',
        border: 'border-emerald-500/30',
        text: 'text-emerald-400',
        badge: 'bg-emerald-950/60 text-emerald-300 border-emerald-800/80',
        dot: 'bg-emerald-500',
      };
    case 'info':
    default:
      return {
        bg: 'bg-cyan-500/10',
        border: 'border-cyan-500/30',
        text: 'text-cyan-400',
        badge: 'bg-cyan-950/60 text-cyan-300 border-cyan-800/80',
        dot: 'bg-cyan-500',
      };
  }
}

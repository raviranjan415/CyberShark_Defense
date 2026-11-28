import React, { useState, useMemo } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { evidenceApi } from '../../services/api/evidence';
import { EvidenceGraphNode, EvidenceGraphLink } from '../../types';
import { AICitationBadge } from '../../components/ai/AICitationBadge';
import { SeverityBadge } from '../../components/security/SeverityBadge';
import { Button } from '../../components/ui/Button';
import { LoadingSpinner } from '../../components/ui/LoadingStates';
import {
  Share2,
  Filter,
  RefreshCw,
  Search,
  Server,
  User,
  Radio,
  Flame,
  Bug,
  Globe2,
  FileCheck2,
  Crosshair,
  Sparkles,
  Zap,
  Lock,
  ExternalLink,
  Layers,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { cn } from '../../utils/cn';

export const EvidenceGraphPage: React.FC = () => {
  const { data: graphData, isLoading, refetch } = useQuery({
    queryKey: ['evidence-graph-data'],
    queryFn: evidenceApi.getEvidenceGraph,
  });

  const [selectedNode, setSelectedNode] = useState<EvidenceGraphNode | null>(null);
  const [selectedLink, setSelectedLink] = useState<EvidenceGraphLink | null>(null);
  const [activeTypeFilter, setActiveTypeFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [zoomLevel, setZoomLevel] = useState<number>(1);

  const nodeTypes = [
    'all',
    'Asset',
    'User',
    'IP',
    'Incident',
    'CVE',
    'Threat',
    'Evidence',
    'MITRE',
    'AIDecision',
    'SOARAction',
    'Policy',
  ];

  // Preset fixed coordinates for structured graph layout
  const layoutNodes = useMemo(() => {
    if (!graphData) return [];

    const positions: Record<string, { x: number; y: number }> = {
      'IP-198-51-100-24': { x: 80, y: 120 },
      'THR-001': { x: 80, y: 280 },
      'AST-001': { x: 260, y: 120 },
      'CVE-2024-38077': { x: 260, y: 20 },
      'USR-003': { x: 260, y: 380 },
      'AST-002': { x: 440, y: 380 },
      'INC-00124': { x: 440, y: 180 },
      'EV-10234': { x: 260, y: 260 },
      'EV-10235': { x: 170, y: 200 },
      'EV-10241': { x: 440, y: 290 },
      'EV-10242': { x: 260, y: 320 },
      'T1059.001': { x: 620, y: 330 },
      'T1071.001': { x: 620, y: 250 },
      'AI-DEC-01': { x: 620, y: 160 },
      'SOAR-ACT-001': { x: 780, y: 160 },
      'POL-IR-004': { x: 780, y: 270 },
      'USR-001': { x: 780, y: 50 },
    };

    return graphData.nodes.map((node) => ({
      ...node,
      x: positions[node.id]?.x || Math.random() * 600 + 100,
      y: positions[node.id]?.y || Math.random() * 300 + 50,
    }));
  }, [graphData]);

  // Filter nodes & links
  const visibleNodes = useMemo(() => {
    return layoutNodes.filter((node) => {
      if (activeTypeFilter !== 'all' && node.type !== activeTypeFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return (
          node.label.toLowerCase().includes(q) ||
          (node.subLabel && node.subLabel.toLowerCase().includes(q)) ||
          node.type.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [layoutNodes, activeTypeFilter, searchQuery]);

  const visibleNodeIds = useMemo(() => new Set(visibleNodes.map((n) => n.id)), [visibleNodes]);

  const visibleLinks = useMemo(() => {
    if (!graphData) return [];
    return graphData.links.filter(
      (l) => visibleNodeIds.has(l.source) && visibleNodeIds.has(l.target)
    );
  }, [graphData, visibleNodeIds]);

  const getNodeColor = (type: EvidenceGraphNode['type']) => {
    switch (type) {
      case 'Incident':
        return '#ef4444'; // Red
      case 'Asset':
        return '#06b6d4'; // Cyan
      case 'Evidence':
        return '#10b981'; // Emerald
      case 'Threat':
        return '#f97316'; // Orange
      case 'MITRE':
        return '#818cf8'; // Indigo
      case 'AIDecision':
        return '#a855f7'; // Purple
      case 'SOARAction':
        return '#eab308'; // Amber
      case 'User':
        return '#38bdf8'; // Sky
      case 'IP':
        return '#f43f5e'; // Rose
      case 'CVE':
        return '#fb923c'; // Orange
      case 'Policy':
        return '#64748b'; // Slate
      default:
        return '#94a3b8';
    }
  };

  const getNodeIcon = (type: EvidenceGraphNode['type']) => {
    switch (type) {
      case 'Asset':
        return <Server className="w-3 h-3" />;
      case 'User':
        return <User className="w-3 h-3" />;
      case 'IP':
        return <Radio className="w-3 h-3" />;
      case 'Incident':
        return <Flame className="w-3 h-3" />;
      case 'CVE':
        return <Bug className="w-3 h-3" />;
      case 'Threat':
        return <Globe2 className="w-3 h-3" />;
      case 'Evidence':
        return <FileCheck2 className="w-3 h-3" />;
      case 'MITRE':
        return <Crosshair className="w-3 h-3" />;
      case 'AIDecision':
        return <Sparkles className="w-3 h-3" />;
      case 'SOARAction':
        return <Zap className="w-3 h-3" />;
      case 'Policy':
        return <Lock className="w-3 h-3" />;
      default:
        return <Share2 className="w-3 h-3" />;
    }
  };

  return (
    <div className="space-y-4 flex flex-col h-[calc(100vh-6.5rem)]">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#0c121e] border border-[#1f2d47] p-3.5 rounded-lg">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-indigo-950/60 border border-indigo-800/80 rounded text-indigo-400">
            <Share2 className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-sm font-bold font-mono text-slate-100 uppercase tracking-wide">
                INTERACTIVE EVIDENCE RELATIONSHIP GRAPH
              </h1>
              <span className="text-[10px] font-mono px-1.5 py-0.2 bg-cyan-950/60 border border-cyan-800/80 text-cyan-300 rounded font-semibold">
                CROSS-SOURCE LINK ANALYSIS
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Multi-entity graph linking compromised endpoints, attacker infrastructure, MITRE techniques, and SOAR containment rules.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setZoomLevel((z) => Math.min(1.5, z + 0.1))}
            leftIcon={<ZoomIn className="w-3 h-3" />}
          >
            Zoom In
          </Button>
          <Button
            variant="secondary"
            size="xs"
            onClick={() => setZoomLevel((z) => Math.max(0.7, z - 0.1))}
            leftIcon={<ZoomOut className="w-3 h-3" />}
          >
            Zoom Out
          </Button>
          <Button
            variant="ghost"
            size="xs"
            onClick={() => {
              setZoomLevel(1);
              setSelectedNode(null);
              setSelectedLink(null);
            }}
          >
            Reset
          </Button>
        </div>
      </div>

      {/* Filter Pills Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-[#080d17] border border-[#182235] p-2.5 rounded-lg font-mono text-xs">
        <div className="flex items-center gap-2 flex-1 max-w-xs bg-[#0c1220] border border-[#1f2d47] px-2 py-1 rounded">
          <Search className="w-3 h-3 text-slate-500" />
          <input
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search graph nodes..."
            className="w-full bg-transparent text-xs text-slate-200 focus:outline-none placeholder-slate-500"
          />
        </div>

        <div className="flex items-center gap-1 overflow-x-auto no-scrollbar py-0.5">
          {nodeTypes.map((t) => (
            <button
              key={t}
              onClick={() => setActiveTypeFilter(t)}
              className={cn(
                'px-2 py-0.5 rounded text-[11px] whitespace-nowrap transition-colors',
                activeTypeFilter === t
                  ? 'bg-cyan-600 text-white font-bold'
                  : 'bg-[#121b2f] text-slate-400 hover:text-slate-200'
              )}
            >
              {t === 'all' ? 'All Entities' : t}
            </button>
          ))}
        </div>
      </div>

      {/* Main Canvas & Inspection Drawer */}
      <div className="flex-1 grid grid-cols-1 lg:grid-cols-4 gap-4 overflow-hidden">
        {/* Graph Canvas Container (3 Cols) */}
        <div className="lg:col-span-3 bg-[#0a0f1d] border border-[#1f2d47] rounded-lg overflow-hidden relative flex items-center justify-center p-4">
          {isLoading ? (
            <LoadingSpinner size="lg" text="Rendering entity relationships..." />
          ) : (
            <svg
              className="w-full h-full min-h-[460px]"
              viewBox="0 0 900 480"
              style={{ transform: `scale(${zoomLevel})`, transformOrigin: 'center center' }}
            >
              {/* Grid pattern background in SVG */}
              <defs>
                <pattern id="graphGrid" width="30" height="30" patternUnits="userSpaceOnUse">
                  <path d="M 30 0 L 0 0 0 30" fill="none" stroke="#131e33" strokeWidth="0.8" />
                </pattern>
                <marker
                  id="arrowhead"
                  markerWidth="8"
                  markerHeight="6"
                  refX="14"
                  refY="3"
                  orient="auto"
                >
                  <polygon points="0 0, 8 3, 0 6" fill="#3b5280" />
                </marker>
              </defs>
              <rect width="900" height="480" fill="url(#graphGrid)" />

              {/* Render Links / Edges */}
              {visibleLinks.map((link, idx) => {
                const sourceNode = layoutNodes.find((n) => n.id === link.source);
                const targetNode = layoutNodes.find((n) => n.id === link.target);
                if (!sourceNode || !targetNode) return null;

                const isLinkSelected =
                  selectedLink?.source === link.source && selectedLink?.target === link.target;

                return (
                  <g
                    key={idx}
                    onClick={() => {
                      setSelectedLink(link);
                      setSelectedNode(null);
                    }}
                    className="cursor-pointer group"
                  >
                    <line
                      x1={sourceNode.x}
                      y1={sourceNode.y}
                      x2={targetNode.x}
                      y2={targetNode.y}
                      stroke={isLinkSelected ? '#06b6d4' : '#223452'}
                      strokeWidth={isLinkSelected ? 2.5 : 1.5}
                      strokeDasharray={link.confidence < 95 ? '4 2' : 'none'}
                      markerEnd="url(#arrowhead)"
                      className="group-hover:stroke-cyan-400 transition-colors"
                    />
                    {/* Relationship label on mid-point */}
                    <text
                      x={(sourceNode.x! + targetNode.x!) / 2}
                      y={(sourceNode.y! + targetNode.y!) / 2 - 4}
                      fill={isLinkSelected ? '#38bdf8' : '#64748b'}
                      fontSize="9"
                      fontFamily="JetBrains Mono"
                      textAnchor="middle"
                      className="select-none pointer-events-none"
                    >
                      {link.relationship}
                    </text>
                  </g>
                );
              })}

              {/* Render Nodes */}
              {visibleNodes.map((node) => {
                const isSelected = selectedNode?.id === node.id;
                const color = getNodeColor(node.type);

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                    onClick={() => {
                      setSelectedNode(node);
                      setSelectedLink(null);
                    }}
                    className="cursor-pointer group"
                  >
                    {/* Outer halo when selected */}
                    {isSelected && (
                      <circle r="22" fill="none" stroke="#06b6d4" strokeWidth="2" opacity="0.8" className="animate-pulse" />
                    )}

                    {/* Node base circle */}
                    <circle
                      r="16"
                      fill="#0c121e"
                      stroke={color}
                      strokeWidth={isSelected ? 2.5 : 1.5}
                      className="group-hover:scale-110 transition-transform"
                    />

                    {/* Inner color dot */}
                    <circle r="5" fill={color} />

                    {/* Node Text Label */}
                    <text
                      y="26"
                      fill={isSelected ? '#38bdf8' : '#e2e8f0'}
                      fontSize="10"
                      fontWeight="bold"
                      fontFamily="JetBrains Mono"
                      textAnchor="middle"
                      className="select-none pointer-events-none"
                    >
                      {node.label}
                    </text>

                    {/* Sub-label */}
                    {node.subLabel && (
                      <text
                        y="36"
                        fill="#64748b"
                        fontSize="8"
                        fontFamily="JetBrains Mono"
                        textAnchor="middle"
                        className="select-none pointer-events-none"
                      >
                        {node.subLabel}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          )}

          {/* Quick Graph Instructions Overlay */}
          <div className="absolute bottom-3 left-3 px-2.5 py-1 bg-[#090e18]/90 border border-[#1f2d47] rounded text-[10px] font-mono text-slate-400">
            Click any node or relationship line to inspect supporting evidence
          </div>
        </div>

        {/* Right Inspection Panel (1 Col) */}
        <div className="bg-[#0e1526] border border-[#1f2d47] rounded-lg p-4 font-mono text-xs overflow-y-auto space-y-4">
          <div className="border-b border-[#182235] pb-2">
            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
              INSPECTION INSPECTOR
            </h3>
          </div>

          {/* Selected Node Inspector */}
          {selectedNode ? (
            <div className="space-y-3 animate-in fade-in duration-100">
              <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-slate-500 uppercase">{selectedNode.type}</span>
                  {selectedNode.severity && <SeverityBadge severity={selectedNode.severity} size="xs" />}
                </div>
                <h4 className="text-sm font-bold text-cyan-300">{selectedNode.label}</h4>
                {selectedNode.subLabel && (
                  <p className="text-[11px] text-slate-400 font-sans">{selectedNode.subLabel}</p>
                )}
              </div>

              {selectedNode.riskScore !== undefined && (
                <div className="flex justify-between bg-[#080d17] p-2 rounded border border-[#182235]">
                  <span className="text-slate-400">Calculated Risk:</span>
                  <span className="text-red-400 font-bold">{selectedNode.riskScore}/100</span>
                </div>
              )}

              {selectedNode.trustScore !== undefined && (
                <div className="flex justify-between bg-[#080d17] p-2 rounded border border-[#182235]">
                  <span className="text-slate-400">Evidence Trust:</span>
                  <span className="text-emerald-400 font-bold">{selectedNode.trustScore}/100</span>
                </div>
              )}

              {/* Direct Link to Entity Page */}
              <div className="pt-2">
                {selectedNode.type === 'Asset' && (
                  <Link
                    to={`/assets/${selectedNode.id}`}
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-center block transition-colors text-slate-200"
                  >
                    Open Asset Record →
                  </Link>
                )}
                {selectedNode.type === 'Incident' && (
                  <Link
                    to={`/incidents/${selectedNode.id}`}
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-center block transition-colors text-slate-200"
                  >
                    Open Incident Workspace →
                  </Link>
                )}
                {selectedNode.type === 'Evidence' && (
                  <Link
                    to={`/evidence/${selectedNode.id}`}
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-center block transition-colors text-slate-200"
                  >
                    Inspect Trust Score →
                  </Link>
                )}
                {selectedNode.type === 'SOARAction' && (
                  <Link
                    to="/ai-soar"
                    className="w-full py-1.5 bg-[#16223b] hover:bg-cyan-600 hover:text-white border border-[#23334d] hover:border-cyan-500 rounded text-center block transition-colors text-slate-200"
                  >
                    Open SOAR Gate →
                  </Link>
                )}
              </div>
            </div>
          ) : selectedLink ? (
            /* Selected Link Inspector */
            <div className="space-y-3 animate-in fade-in duration-100">
              <div className="p-2.5 bg-[#080d17] border border-[#182235] rounded space-y-1">
                <span className="text-[10px] text-slate-500 uppercase">Correlated Relationship</span>
                <h4 className="text-xs font-bold text-cyan-300">
                  {selectedLink.source} → {selectedLink.target}
                </h4>
                <div className="text-[11px] text-slate-300 font-sans">
                  Type: <strong>{selectedLink.relationship}</strong>
                </div>
                <div className="text-[10px] text-slate-400">
                  Correlation Confidence: <strong className="text-emerald-400">{selectedLink.confidence}%</strong>
                </div>
              </div>

              {selectedLink.supportingEvidenceIds.length > 0 && (
                <div className="space-y-2">
                  <span className="text-[10px] text-slate-400 uppercase block">Supporting Evidence</span>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedLink.supportingEvidenceIds.map((ev) => (
                      <AICitationBadge key={ev} evidenceId={ev} />
                    ))}
                  </div>
                </div>
              )}
            </div>
          ) : (
            <div className="text-slate-500 text-xs text-center py-10">
              Select any graph entity or relationship edge to inspect forensic correlation and supporting evidence.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

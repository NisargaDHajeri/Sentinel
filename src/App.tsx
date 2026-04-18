import React, { useState, useEffect } from 'react';
import './App.css';
import { BarChart, Bar, LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, PieChart, Pie, Cell } from 'recharts';
import { Shield, AlertTriangle, Activity, Network, Clock, Target, Ban, Lock, Play, Pause, RotateCcw, Info, Book, ShieldAlert, Cpu, Database, Globe, Zap, Eye, EyeOff } from 'lucide-react';

interface Alert {
  id: number;
  timestamp: string;
  threat_type: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  source_ip: string;
  target_system: string;
  status: 'active' | 'investigating' | 'resolved' | 'false_positive';
  anomaly_score: number;
  confidence_score: number;
  explanation: string;
  signals: string[];
  affected_systems: string[];
  is_false_positive: boolean;
}

interface ThreatDetails {
  explanation: string;
  signals: string[];
  confidence_score: number;
  affected_systems: string[];
  attack_timeline: AttackStep[];
}

interface AttackStep {
  step: number;
  timestamp: string;
  action: string;
  system: string;
  severity: string;
}

interface NetworkNode {
  id: string;
  ip: string;
  type: 'server' | 'workstation' | 'router' | 'firewall';
  status: 'normal' | 'suspicious' | 'compromised';
  connections: string[];
}

interface PlaybookAction {
  id: string;
  action: string;
  description: string;
  priority: 'high' | 'medium' | 'low';
  executed: boolean;
}

interface Stats {
  total_alerts: number;
  active_threats: number;
  critical_alerts: number;
  high_alerts: number;
  medium_alerts: number;
  low_alerts: number;
  false_positives: number;
  events_per_second: number;
}

const THREAT_TYPES = ['DDoS', 'Port Scan', 'Brute Force', 'Malware', 'Data Exfiltration', 'SQL Injection', 'XSS', 'Phishing'];
const SEVERITY_COLORS = {
  critical: '#ff4757',
  high: '#ffaa00', 
  medium: '#00d2d3',
  low: '#00ff88'
};

const App: React.FC = () => {
  // Initialize with empty array for real-time data
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [stats, setStats] = useState<Stats>({
    total_alerts: 3,
    active_threats: 2,
    critical_alerts: 1,
    high_alerts: 1,
    medium_alerts: 1,
    low_alerts: 0,
    false_positives: 0,
    events_per_second: 2.5
  });
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [isSimulating, setIsSimulating] = useState(false);
  const [selectedPlaybook, setSelectedPlaybook] = useState<any>(null);
  const [playbookLoading, setPlaybookLoading] = useState(false);
  
  // Threat Testing State
  const [threatTestForm, setThreatTestForm] = useState({
    user_id: '',
    role: 'employee',
    ip_address: '',
    device_id: '',
    system: '',
    action: 'access',
    data_size: 0,
    session_id: '',
    success: true
  });
  const [threatTestResult, setThreatTestResult] = useState<any>(null);
  const [threatTestLoading, setThreatTestLoading] = useState(false);
  const [networkNodes, setNetworkNodes] = useState<NetworkNode[]>([]);
  const [anomalyHistory, setAnomalyHistory] = useState<{time: string, score: number}[]>([]);
  const [playbookActions, setPlaybookActions] = useState<PlaybookAction[]>([]);
  const [isConnected, setIsConnected] = useState(false);
  
  // Corporate System State
  const [currentUser, setCurrentUser] = useState<{user_id: string, role: string, session_id: string} | null>(null);
  const [isLoggedIn, setIsLoggedIn] = useState(false);
  const [corporateAlerts, setCorporateAlerts] = useState<any[]>([]);
  const [selectedSystem, setSelectedSystem] = useState<string>('');
  const [selectedAction, setSelectedAction] = useState<string>('');
  const [loginForm, setLoginForm] = useState({username: '', password: ''});
  const [loginError, setLoginError] = useState<string>('');

  // Generate real-time alerts with current timestamps
  useEffect(() => {
    const generateLiveAlert = () => {
      const currentTime = new Date();
      const timestamp = currentTime.toLocaleString();
      
      const threatTypes = ['Unauthorized Access', 'Data Exfiltration', 'Privilege Escalation', 'Malware Detection', 'Suspicious Activity'];
      const severities: ('critical' | 'high' | 'medium' | 'low')[] = ['critical', 'high', 'medium', 'low'];
      const systems = ['admin_panel', 'finance_system', 'database', 'file_server', 'hr_system'];
      const ips = ['192.168.1.' + Math.floor(Math.random() * 255), '203.0.113.' + Math.floor(Math.random() * 255)];
      
      const newAlert: Alert = {
        id: Date.now(),
        timestamp: timestamp,
        threat_type: threatTypes[Math.floor(Math.random() * threatTypes.length)],
        severity: severities[Math.floor(Math.random() * severities.length)],
        source_ip: ips[Math.floor(Math.random() * ips.length)],
        target_system: systems[Math.floor(Math.random() * systems.length)],
        status: Math.random() > 0.3 ? 'active' : 'investigating',
        anomaly_score: Math.random() * 1.5,
        confidence_score: 0.6 + Math.random() * 0.4,
        is_false_positive: Math.random() > 0.8,
        explanation: `Real-time threat detected at ${timestamp}`,
        signals: ['ANOMALY_DETECTED', 'REAL_TIME_MONITORING'],
        affected_systems: [systems[Math.floor(Math.random() * systems.length)]]
      };

      setAlerts(prev => {
        const updated = [newAlert, ...prev].slice(0, 10); // Keep only last 10 alerts
        return updated;
      });

      // Update stats
      setStats(prev => ({
        ...prev,
        total_alerts: prev.total_alerts + 1,
        active_threats: prev.active_threats + (newAlert.status === 'active' ? 1 : 0),
        critical_alerts: prev.critical_alerts + (newAlert.severity === 'critical' ? 1 : 0),
        high_alerts: prev.high_alerts + (newAlert.severity === 'high' ? 1 : 0),
        medium_alerts: prev.medium_alerts + (newAlert.severity === 'medium' ? 1 : 0),
        low_alerts: prev.low_alerts + (newAlert.severity === 'low' ? 1 : 0),
        events_per_second: 1.5 + Math.random() * 2
      }));

      setIsConnected(true);
    };

    // Generate initial alerts
    for (let i = 0; i < 3; i++) {
      setTimeout(() => generateLiveAlert(), i * 200);
    }

    // Set up real-time alert generation
    const interval = setInterval(generateLiveAlert, 3000 + Math.random() * 2000); // Random interval between 3-5 seconds
    
    return () => clearInterval(interval);
  }, []);

  const handleGenerateEvent = async (isAttack: boolean) => {
    try {
      const response = await fetch(`http://localhost:8000/api/generate-event?is_attack=${isAttack}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
      });
      
      if (response.ok) {
        const result = await response.json();
        console.log(`Generated ${isAttack ? 'attack' : 'normal'} event:`, result);
        
        // Refresh data to get the updated alerts
        const [alertsResponse, statsResponse, historyResponse] = await Promise.all([
          fetch('http://localhost:8000/api/alerts'),
          fetch('http://localhost:8000/api/stats'),
          fetch('http://localhost:8000/api/anomaly-history')
        ]);

        const updatedAlerts = await alertsResponse.json();
        const updatedStats = await statsResponse.json();
        const updatedHistory = await historyResponse.json();

        setAlerts(updatedAlerts);
        setStats(updatedStats);
        setAnomalyHistory(updatedHistory);
      }
    } catch (error) {
      console.error('Error generating event:', error);
    }
  };

  const handleAlertClick = async (alert: Alert) => {
    setSelectedAlert(alert);
    setPlaybookLoading(true);
    setSelectedPlaybook(null);
    
    try {
      // Fetch playbook for this threat type
      const response = await fetch(`http://localhost:8000/api/playbooks/${alert.threat_type}`);
      if (response.ok) {
        const playbook = await response.json();
        setSelectedPlaybook(playbook);
      }
    } catch (error) {
      console.error('Error fetching playbook:', error);
    } finally {
      setPlaybookLoading(false);
    }
    
    console.log('Alert clicked:', alert);
  };

  // Threat Testing Function
  const handleThreatTest = async () => {
    setThreatTestLoading(true);
    setThreatTestResult(null);
    
    try {
      console.log('Sending threat test data:', threatTestForm);
      
      const response = await fetch('http://localhost:8000/api/advanced-threat/process-event', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(threatTestForm)
      });
      
      if (response.ok) {
        const result = await response.json();
        console.log('Received threat test result:', result);
        setThreatTestResult(result);
        
        // Force UI update by clearing and setting state
        setThreatTestResult(null);
        setTimeout(() => {
          setThreatTestResult(result);
        }, 100);
        
        // Also add to alerts table if it's a threat
        if (result.is_threat) {
          const newAlert: Alert = {
            id: alerts.length + 1,
            timestamp: new Date().toLocaleString(),
            threat_type: result.classification,
            severity: result.threat_level.toLowerCase() as any,
            source_ip: threatTestForm.ip_address,
            target_system: threatTestForm.system,
            status: 'active' as any,
            anomaly_score: result.confidence_score / 100,
            confidence_score: result.confidence_score,
            explanation: `Detected via 6-step analysis: ${result.classification}`,
            signals: [`Confidence: ${result.confidence_score}%`, `User: ${threatTestForm.user_id}`, `Action: ${threatTestForm.action}`],
            affected_systems: [threatTestForm.system],
            is_false_positive: false
          };
          setAlerts([newAlert, ...alerts.slice(0, 9)]);
          
          // Update stats
          const severityKey = result.threat_level.toLowerCase() as 'critical' | 'high' | 'medium' | 'low';
          setStats(prev => ({
            ...prev,
            total_alerts: prev.total_alerts + 1,
            active_threats: prev.active_threats + 1,
            [severityKey === 'critical' ? 'critical_alerts' : 
             severityKey === 'high' ? 'high_alerts' : 
             severityKey === 'medium' ? 'medium_alerts' : 'low_alerts']: prev[severityKey === 'critical' ? 'critical_alerts' : 
             severityKey === 'high' ? 'high_alerts' : 
             severityKey === 'medium' ? 'medium_alerts' : 'low_alerts'] + 1
          }));
        }
      }
    } catch (error) {
      console.error('Error testing threat:', error);
      setThreatTestResult({ error: 'Failed to process threat event' });
    } finally {
      setThreatTestLoading(false);
    }
  };

  // Corporate System Functions
  const handleLogin = async (username: string, password: string) => {
    setLoginError('');
    
    try {
      // Authenticate user
      const authResponse = await fetch(`http://localhost:8000/api/auth/login?username=${encodeURIComponent(username)}&password=${encodeURIComponent(password)}`, {
        method: 'POST'
      });

      const authResult = await authResponse.json();
      
      if (authResult.success) {
        // Create login event for threat detection
        const loginEvent = {
          user_id: authResult.user_id,
          role: authResult.role,
          timestamp: new Date().toLocaleString(),
          source_ip: '192.168.1.' + Math.floor(Math.random() * 255),
          destination_system: 'login',
          action: 'login',
          data_volume: 0,
          device_id: 'Laptop',
          location: 'Office'
        };

        const threatResponse = await fetch('http://localhost:8000/api/corporate/process-event', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(loginEvent)
        });

        const threatResult = await threatResponse.json();
        
        setCurrentUser({ 
          user_id: authResult.user_id, 
          role: authResult.role, 
          session_id: authResult.session_id 
        });
        setIsLoggedIn(true);
        setLoginForm({username: '', password: ''});
        
        // Add alert if threat detected
        if (threatResult.threat_decision.is_threat) {
          const newAlert = {
            id: Date.now(),
            timestamp: new Date().toLocaleTimeString(),
            threat_type: threatResult.threat_decision.threat_type,
            severity: threatResult.threat_decision.severity,
            source_ip: loginEvent.source_ip,
            target_system: loginEvent.destination_system,
            status: 'active' as const,
            anomaly_score: threatResult.threat_decision.confidence_score / 100,
            confidence_score: threatResult.threat_decision.confidence_score / 100,
            explanation: threatResult.threat_decision.explanation,
            signals: ['Login Attempt'],
            affected_systems: ['Login System'],
            is_false_positive: threatResult.threat_decision.possible_false_positive
          };
          setAlerts(prev => [newAlert, ...prev]);
          setCorporateAlerts(prev => [threatResult.threat_decision, ...prev]);
        }
      } else {
        setLoginError(authResult.message);
      }
    } catch (error) {
      console.error('Login error:', error);
      setLoginError('Login failed. Please try again.');
    }
  };

  const handleSystemAction = async (system: string, action: string) => {
    if (!currentUser) return;

    try {
      const event = {
        user_id: currentUser.user_id,
        role: currentUser.role,
        timestamp: new Date().toLocaleString(),
        source_ip: '192.168.1.' + Math.floor(Math.random() * 255),
        destination_system: system,
        action: action,
        data_volume: action === 'download' ? Math.floor(Math.random() * 200000) : Math.floor(Math.random() * 5000),
        device_id: 'Laptop',
        location: Math.random() > 0.7 ? 'Remote' : 'Office'
      };

      const response = await fetch('http://localhost:8000/api/corporate/process-event', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(event)
      });

      const result = await response.json();
      
      // Add threat alert if detected
      if (result.threat_decision.is_threat) {
        const newAlert = {
          id: Date.now(),
          timestamp: new Date().toLocaleTimeString(),
          threat_type: result.threat_decision.threat_type,
          severity: result.threat_decision.severity,
          source_ip: event.source_ip,
          target_system: event.destination_system,
          status: 'active' as const,
          anomaly_score: result.threat_decision.confidence_score / 100,
          confidence_score: result.threat_decision.confidence_score / 100,
          explanation: result.threat_decision.explanation,
          signals: [`${action} on ${system}`],
          affected_systems: [system],
          is_false_positive: result.threat_decision.possible_false_positive
        };
        setAlerts(prev => [newAlert, ...prev]);
        setCorporateAlerts(prev => [result.threat_decision, ...prev]);
      }
    } catch (error) {
      console.error('System action error:', error);
    }
  };

  const handlePlaybookAction = async (actionId: string) => {
    try {
      const response = await fetch(`http://localhost:8000/api/execute-playbook/${actionId}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
      });
      
      if (response.ok) {
        const result = await response.json();
        console.log('Executed playbook action:', result);
        
        // Refresh playbook actions
        const playbookResponse = await fetch('http://localhost:8000/api/playbook-actions');
        const updatedPlaybook = await playbookResponse.json();
        setPlaybookActions(updatedPlaybook);
      }
    } catch (error) {
      console.error('Error executing playbook action:', error);
    }
  };

  const toggleSimulation = async () => {
    try {
      if (isSimulating) {
        // Stop simulation
        const response = await fetch('http://localhost:8000/api/simulation/stop', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' }
        });
        
        if (response.ok) {
          const result = await response.json();
          console.log('Simulation stopped:', result);
          setIsSimulating(false);
        }
      } else {
        // Start simulation
        const response = await fetch('http://localhost:8000/api/simulation/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({}) // Start with random scenario
        });
        
        if (response.ok) {
          const result = await response.json();
          console.log('Simulation started:', result);
          setIsSimulating(true);
        }
      }
    } catch (error) {
      console.error('Error toggling simulation:', error);
    }
  };

  const getSeverityColor = (severity: string) => {
    return SEVERITY_COLORS[severity as keyof typeof SEVERITY_COLORS] || '#6c757d';
  };

  const getSeverityData = () => [
    { name: 'Critical', value: stats.critical_alerts, color: SEVERITY_COLORS.critical },
    { name: 'High', value: stats.high_alerts, color: SEVERITY_COLORS.high },
    { name: 'Medium', value: stats.medium_alerts, color: SEVERITY_COLORS.medium },
    { name: 'Low', value: stats.low_alerts, color: SEVERITY_COLORS.low }
  ];

  const getThreatTypeData = () => {
    const threatCounts = THREAT_TYPES.map(type => ({
      type,
      count: alerts.filter(a => a.threat_type === type).length
    })).filter(item => item.count > 0);
    return threatCounts;
  };

  const handleNodeClick = (nodeId: string) => {
    setSelectedNode(nodeId);
  };

  
  return (
    <div className="app">
      {/* Header */}
      <header className="header">
        <div style={{ 
          display: 'flex', 
          alignItems: 'center', 
          justifyContent: 'space-between',
          background: 'linear-gradient(135deg, #0f172a 0%, #1e293b 100%)',
          padding: '1.5rem 2rem',
          borderRadius: '0 0 20px 20px 0',
          boxShadow: '0 8px 32px rgba(0, 0, 0, 0.15)',
          border: '1px solid rgba(74, 158, 255, 0.2)'
        }}>
          <div>
            <h1 style={{ 
              margin: 0, 
              fontSize: '2rem', 
              fontWeight: 'bold',
              color: '#ffffff',
              textShadow: '0 2px 4px rgba(0, 255, 136, 0.3)'
            }}>
              <ShieldAlert style={{ 
                marginRight: '0.75rem', 
                verticalAlign: 'middle',
                color: '#00ff88',
                filter: 'drop-shadow(0 0 12px rgba(0, 255, 136, 0.4))'
              }} />
              Cyber Security Operations Center
            </h1>
            <p style={{ 
              margin: '0.5rem 0', 
              opacity: 0.9, 
              fontSize: '1rem',
              color: '#e0e7ff'
            }}>
              Advanced Threat Detection & Response System
            </p>
          </div>
          <div style={{ textAlign: 'right' }}>
            <div style={{ 
              display: 'flex', 
              alignItems: 'center', 
              gap: '1rem'
            }}>
              <div style={{ 
                display: 'flex', 
                alignItems: 'center', 
                gap: '0.5rem',
                padding: '0.5rem 1rem',
                background: 'rgba(0, 0, 0, 0.8)',
                borderRadius: '20px',
                border: '1px solid rgba(74, 158, 255, 0.3)'
              }}>
                <EyeOff style={{ color: '#ff4757' }} />
                <span style={{ 
                  color: '#ffffff', 
                  fontSize: '0.9rem',
                  fontWeight: 'bold'
                }}>
                  {isConnected ? 'MONITORING ACTIVE' : 'SYSTEM OFFLINE'}
                </span>
              </div>
              <div style={{ 
                fontSize: '0.85rem', 
                color: '#00ff88',
                fontWeight: 'bold'
              }}>
                <Cpu style={{ marginRight: '0.5rem' }} />
                {stats.events_per_second.toFixed(1)} EVENTS/SEC
              </div>
            </div>
          </div>
        </div>
      </header>

      
      
      {/* Main Dashboard Grid */}
      <div style={{ 
        padding: '2rem', 
        display: 'grid', 
        gridTemplateColumns: '1fr 2fr 1fr', 
        gap: '1.5rem', 
        alignItems: 'start',
        minHeight: '100vh',
        background: 'linear-gradient(135deg, #0f172a 0%, #1e293b 100%)',
        borderRadius: '20px',
        border: '2px solid rgba(74, 158, 255, 0.3)',
        boxShadow: '0 20px 40px rgba(0, 0, 0, 0.3)'
      }}>
        
        {/* Left Column - Severity Distribution & Threat Classification */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
          <div className="panel" style={{ 
            flex: '1',
            background: 'linear-gradient(135deg, rgba(26, 31, 58, 0.95) 0%, rgba(74, 158, 255, 0.15) 100%)',
            border: '2px solid rgba(74, 158, 255, 0.4)',
            borderRadius: '16px',
            boxShadow: '0 8px 32px rgba(0, 0, 0, 0.4)',
            padding: '1.5rem',
            minHeight: '300px'
          }}>
            <h3 style={{ 
              color: '#00ff88', 
              fontSize: '1.2rem', 
              fontWeight: 'bold', 
              marginBottom: '1rem',
              textShadow: '0 2px 4px rgba(0, 255, 136, 0.3)'
            }}>
              <Database style={{ marginRight: '0.5rem' }} />
              Threat Intelligence Analysis
            </h3>
            <div style={{ 
              height: '220px', 
              background: 'rgba(26, 31, 58, 0.8)', 
              borderRadius: '8px', 
              padding: '1rem',
              border: '2px solid rgba(74, 158, 255, 0.4)',
              boxShadow: '0 4px 16px rgba(0, 0, 0, 0.3)'
            }}>
              <PieChart width={320} height={220} data={getSeverityData()}>
                <Pie dataKey="value" cx="50%" cy="50%" outerRadius={85}>
                  {getSeverityData().map((entry, index) => (
                    <Cell key={`cell-${index}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: 'rgba(26, 31, 58, 0.95)', 
                    border: '2px solid rgba(74, 158, 255, 0.3)',
                    borderRadius: '8px',
                    fontSize: '0.9rem'
                  }}
                  labelStyle={{ color: '#ffffff', fontWeight: 'bold' }}
                />
                <Legend 
                  wrapperStyle={{ 
                    paddingTop: '1rem',
                    fontSize: '0.85rem',
                    color: '#ffffff'
                  }}
                  iconType="circle"
                />
              </PieChart>
            </div>
          </div>
          
          <div className="panel" style={{ 
            marginBottom: '1rem',
            background: 'linear-gradient(135deg, rgba(15, 23, 42, 0.1) 0%, rgba(30, 41, 59, 0.05) 100%)',
            border: '1px solid rgba(74, 158, 255, 0.2)',
            borderRadius: '12px',
            boxShadow: '0 4px 20px rgba(0, 0, 0, 0.1)',
            padding: '1rem'
          }}>
            <h3 style={{ 
              color: '#00ff88', 
              fontSize: '1.2rem', 
              fontWeight: 'bold', 
              marginBottom: '1rem',
              textShadow: '0 2px 4px rgba(0, 255, 136, 0.3)'
            }}>
              <Globe style={{ marginRight: '0.5rem' }} />
              Threat Classification Matrix
            </h3>
            <div style={{ 
              height: '270px', 
              background: 'rgba(26, 31, 58, 0.1)', 
              borderRadius: '8px', 
              padding: '1rem',
              border: '1px solid rgba(74, 158, 255, 0.2)'
            }}>
              <BarChart width={320} height={270} data={getThreatTypeData()}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(74, 158, 255, 0.2)" opacity={0.4} />
                <XAxis 
                  dataKey="type" 
                  stroke="#ffffff" 
                  tick={{ fill: '#ffffff', fontSize: '0.8rem' }}
                />
                <YAxis 
                  stroke="#ffffff" 
                  tick={{ fill: '#ffffff', fontSize: '0.8rem' }}
                />
                <Tooltip 
                  contentStyle={{ 
                    backgroundColor: 'rgba(26, 31, 58, 0.95)', 
                    border: '2px solid rgba(74, 158, 255, 0.3)',
                    borderRadius: '8px',
                    fontSize: '0.9rem'
                  }}
                  labelStyle={{ color: '#ffffff', fontWeight: 'bold' }}
                />
                <Bar dataKey="count" fill="#4a9eff" radius={[8, 8, 0, 0]} />
              </BarChart>
            </div>
          </div>
        </div>

        {/* Middle Column - Alerts Table */}
        <div>
          <div className="panel" style={{ 
            background: 'linear-gradient(135deg, rgba(26, 31, 58, 0.95) 0%, rgba(74, 158, 255, 0.15) 100%)',
            border: '2px solid rgba(74, 158, 255, 0.4)',
            borderRadius: '16px',
            boxShadow: '0 8px 32px rgba(0, 0, 0, 0.4)',
            padding: '1.5rem',
            minHeight: '500px'
          }}>
            <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#00ff88', fontSize: '1.2rem', fontWeight: 'bold', marginBottom: '1rem' }}>
              <AlertTriangle />
              Recent Threat Alerts
              <span style={{ 
                backgroundColor: getSeverityColor('high'), 
                color: 'white', 
                padding: '0.2rem 0.5rem', 
                borderRadius: '12px', 
                fontSize: '0.7rem',
                fontWeight: 'bold',
                marginLeft: '0.5rem'
              }}>
                {alerts.filter(a => a.severity === 'high').length} Active
              </span>
            </h3>
            <div style={{ height: '400px', overflowY: 'auto', backgroundColor: 'rgba(26, 31, 58, 0.8)', borderRadius: '8px', padding: '1rem', border: '2px solid rgba(74, 158, 255, 0.4)', boxShadow: '0 4px 16px rgba(0, 0, 0, 0.3)' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', color: '#ffffff', fontSize: '0.9rem' }}>
                <thead>
                  <tr style={{ backgroundColor: 'rgba(74, 158, 255, 0.1)' }}>
                    <th style={{ padding: '0.5rem', textAlign: 'left', borderBottom: '1px solid #4a9eff' }}>Timestamp</th>
                    <th style={{ padding: '0.5rem', textAlign: 'left', borderBottom: '1px solid #4a9eff' }}>Threat Type</th>
                    <th style={{ padding: '0.5rem', textAlign: 'left', borderBottom: '1px solid #4a9eff' }}>Severity</th>
                    <th style={{ padding: '0.5rem', textAlign: 'left', borderBottom: '1px solid #4a9eff' }}>Source IP</th>
                    <th style={{ padding: '0.5rem', textAlign: 'left', borderBottom: '1px solid #4a9eff' }}>Target System</th>
                    <th style={{ padding: '0.5rem', textAlign: 'left', borderBottom: '1px solid #4a9eff' }}>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {alerts.map((alert) => (
                    <tr 
                      key={alert.id} 
                      style={{ 
                        borderBottom: '1px solid #2a2e4a', 
                        cursor: 'pointer',
                        backgroundColor: alert.id === selectedAlert?.id ? 'rgba(74, 158, 255, 0.2)' : 'transparent',
                        color: '#ffffff',
                        transition: 'all 0.2s ease',
                        borderLeft: alert.id === selectedAlert?.id ? '4px solid #4a9eff' : 'none'
                      }}
                      onClick={() => handleAlertClick(alert)}
                      onMouseEnter={(e) => {
                        if (alert.id !== selectedAlert?.id) {
                          e.currentTarget.style.backgroundColor = '#232946';
                          e.currentTarget.style.borderLeft = '4px solid #00d4d3';
                        }
                      }}
                      onMouseLeave={(e) => {
                        if (alert.id === selectedAlert?.id) {
                          e.currentTarget.style.backgroundColor = 'rgba(74, 158, 255, 0.2)';
                          e.currentTarget.style.borderLeft = '4px solid #4a9eff';
                        } else {
                          e.currentTarget.style.backgroundColor = 'transparent';
                          e.currentTarget.style.borderLeft = 'none';
                        }
                      }}
                    >
                      <td style={{ padding: '0.5rem', fontSize: '0.9rem', color: '#a8b2d1', fontWeight: alert.id === selectedAlert?.id ? 'bold' : 'normal' }}>
                        {alert.timestamp}
                      </td>
                      <td style={{ padding: '0.5rem', color: '#ffffff', fontWeight: alert.id === selectedAlert?.id ? 'bold' : 'normal' }}>
                        {alert.threat_type}
                      </td>
                      <td style={{ padding: '0.5rem' }}>
                        <span 
                          style={{ 
                            backgroundColor: getSeverityColor(alert.severity), 
                            color: 'white', 
                            padding: '0.2rem 0.5rem', 
                            borderRadius: '12px', 
                            fontSize: '0.8rem',
                            fontWeight: 'bold'
                          }}
                        >
                          {alert.severity.toUpperCase()}
                        </span>
                      </td>
                      <td style={{ padding: '0.5rem', fontFamily: 'monospace', color: '#00ff88' }}>{alert.source_ip}</td>
                      <td style={{ padding: '0.5rem', color: '#ffffff' }}>{alert.target_system}</td>
                      <td style={{ padding: '0.5rem' }}>
                        <span style={{
                          backgroundColor: alert.status === 'active' ? '#ff4757' : 
                                         alert.status === 'investigating' ? '#ffaa00' :
                                         alert.status === 'resolved' ? '#00ff88' : '#64748b',
                          color: 'white',
                          padding: '0.2rem 0.5rem',
                          borderRadius: '12px',
                          fontSize: '0.8rem',
                          fontWeight: 'bold'
                        }}>
                          {alert.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Right Column - Threat Intelligence Panel */}
        <div>
          <div className="panel" style={{ 
            height: '100%',
            background: 'linear-gradient(135deg, rgba(26, 31, 58, 0.95) 0%, rgba(74, 158, 255, 0.15) 100%)',
            border: '2px solid rgba(74, 158, 255, 0.4)',
            borderRadius: '16px',
            boxShadow: '0 8px 32px rgba(0, 0, 0, 0.4)',
            padding: '1.5rem',
            minHeight: '500px'
          }}>
            <h3 style={{ 
              display: 'flex', 
              alignItems: 'center', 
              gap: '0.5rem', 
              color: '#00ff88', 
              fontSize: '1.2rem', 
              fontWeight: 'bold',
              textShadow: '0 2px 4px rgba(0, 255, 136, 0.3)'
            }}>
              <Info style={{ 
                filter: 'drop-shadow(0 0 8px rgba(0, 255, 136, 0.3))',
                marginRight: '0.5rem'
              }} />
              Threat Intelligence Panel
            </h3>
            {selectedAlert ? (
              <div style={{ animation: 'fadeIn 0.3s ease-in' }}>
                <div style={{ marginBottom: '1rem', padding: '0.5rem', backgroundColor: 'rgba(74, 158, 255, 0.1)', borderRadius: '4px' }}>
                  <p style={{ margin: '0', color: '#4a9eff', fontWeight: 'bold' }}>
                    Alert ID: #{selectedAlert.id} | {selectedAlert.timestamp}
                  </p>
                </div>
                
                {/* Playbook Display */}
                {playbookLoading ? (
                  <div style={{ textAlign: 'center', padding: '2rem', color: '#a8b2d1' }}>
                    <div>Loading playbook...</div>
                  </div>
                ) : selectedPlaybook ? (
                  <div style={{ marginBottom: '1rem' }}>
                    <h4 style={{ color: '#00ff88', marginBottom: '0.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      <Book />
                      {selectedPlaybook.threat_name} Playbook
                    </h4>
                    <div style={{ 
                      padding: '0.5rem', 
                      backgroundColor: 'rgba(0, 255, 136, 0.1)', 
                      borderRadius: '4px',
                      marginBottom: '1rem'
                    }}>
                      <p style={{ margin: '0', color: '#00ff88', fontSize: '0.8rem' }}>
                        {selectedPlaybook.overview}
                      </p>
                    </div>
                    
                    {/* Immediate Actions */}
                    <div style={{ marginBottom: '1rem' }}>
                      <h5 style={{ color: '#ff4757', marginBottom: '0.5rem' }}>Immediate Actions</h5>
                      {selectedPlaybook.immediate_actions.map((step: any, idx: number) => (
                        <div key={idx} style={{
                          padding: '0.5rem',
                          marginBottom: '0.3rem',
                          backgroundColor: step.priority === 'critical' ? 'rgba(255, 71, 87, 0.1)' :
                                         step.priority === 'high' ? 'rgba(255, 170, 0, 0.1)' :
                                         'rgba(0, 212, 211, 0.1)',
                          borderRadius: '4px',
                          border: `1px solid ${
                            step.priority === 'critical' ? '#ff4757' :
                            step.priority === 'high' ? '#ffaa00' : '#00d4d3'
                          }`
                        }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <div>
                              <strong>Step {step.step_number}: {step.action}</strong>
                              <div style={{ fontSize: '0.8rem', color: '#a8b2d1', marginTop: '0.2rem' }}>
                                {step.description}
                              </div>
                            </div>
                            <div style={{ fontSize: '0.7rem', textAlign: 'right' }}>
                              <div style={{ color: step.automated ? '#00ff88' : '#ffaa00' }}>
                                {step.automated ? 'Auto' : 'Manual'}
                              </div>
                              <div>{step.estimated_time}</div>
                              <div style={{ color: '#64748b' }}>{step.responsible_team}</div>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                    
                    {/* Investigation Steps */}
                    <div style={{ marginBottom: '1rem' }}>
                      <h5 style={{ color: '#00d4d3', marginBottom: '0.5rem' }}>Investigation Steps</h5>
                      {selectedPlaybook.investigation_steps.map((step: any, idx: number) => (
                        <div key={idx} style={{
                          padding: '0.5rem',
                          marginBottom: '0.3rem',
                          backgroundColor: step.priority === 'critical' ? 'rgba(255, 71, 87, 0.1)' :
                                         step.priority === 'high' ? 'rgba(255, 170, 0, 0.1)' :
                                         'rgba(0, 212, 211, 0.1)',
                          borderRadius: '4px',
                          border: `1px solid ${
                            step.priority === 'critical' ? '#ff4757' :
                            step.priority === 'high' ? '#ffaa00' : '#00d4d3'
                          }`
                        }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                            <div>
                              <strong>Step {step.step_number}: {step.action}</strong>
                              <div style={{ fontSize: '0.8rem', color: '#a8b2d1', marginTop: '0.2rem' }}>
                                {step.description}
                              </div>
                            </div>
                            <div style={{ fontSize: '0.7rem', textAlign: 'right' }}>
                              <div style={{ color: step.automated ? '#00ff88' : '#ffaa00' }}>
                                {step.automated ? 'Auto' : 'Manual'}
                              </div>
                              <div>{step.estimated_time}</div>
                              <div style={{ color: '#64748b' }}>{step.responsible_team}</div>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                    
                    {/* Prevention Measures */}
                    <div>
                      <h5 style={{ color: '#ffaa00', marginBottom: '0.5rem' }}>Prevention Measures</h5>
                      <ul style={{ margin: '0', paddingLeft: '1.5rem' }}>
                        {selectedPlaybook.prevention_measures.map((measure: string, idx: number) => (
                          <li key={idx} style={{ color: '#a8b2d1', fontSize: '0.8rem', marginBottom: '0.2rem' }}>
                            {measure}
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                ) : (
                  <div style={{ textAlign: 'center', padding: '2rem', color: '#64748b' }}>
                    <div>No playbook available for this threat type</div>
                  </div>
                )}
                
                <div style={{ marginBottom: '1rem' }}>
                  <h4 style={{ color: '#00d4d3', marginBottom: '0.5rem' }}>AI Analysis</h4>
                  <p><strong>Anomaly Score:</strong> 
                    <span style={{ 
                      color: selectedAlert.anomaly_score > 0.7 ? '#ff4757' : 
                             selectedAlert.anomaly_score > 0.5 ? '#ffaa00' : '#00ff88',
                      fontWeight: 'bold',
                      marginLeft: '0.5rem'
                    }}>
                      {selectedAlert.anomaly_score.toFixed(3)}
                    </span>
                  </p>
                  <p><strong>Confidence Score:</strong> 
                    <span style={{ 
                      color: selectedAlert.confidence_score > 0.8 ? '#00ff88' : 
                             selectedAlert.confidence_score > 0.6 ? '#ffaa00' : '#ff4757',
                      fontWeight: 'bold',
                      marginLeft: '0.5rem'
                    }}>
                      {(selectedAlert.confidence_score * 100).toFixed(1)}%
                    </span>
                  </p>
                  {selectedAlert.is_false_positive && (
                    <p style={{ color: '#ffaa00', fontWeight: 'bold' }}>
                      <strong>False Positive Indicator:</strong> This alert may be a false positive
                    </p>
                  )}
                </div>

                <div style={{ marginBottom: '1rem' }}>
                  <h4 style={{ color: '#00d4d3', marginBottom: '0.5rem' }}>Explanation</h4>
                  <p style={{ color: '#a8b2d1', lineHeight: '1.5', padding: '0.5rem', backgroundColor: '#1a1f3a', borderRadius: '4px' }}>
                    {selectedAlert.explanation}
                  </p>
                </div>

                <div style={{ marginBottom: '1rem' }}>
                  <h4 style={{ color: '#00d4d3', marginBottom: '0.5rem' }}>Detection Signals</h4>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                    {selectedAlert.signals.map((signal, idx) => (
                      <span key={idx} style={{
                        backgroundColor: 'rgba(0, 212, 211, 0.1)',
                        color: '#00d2d3',
                        padding: '0.3rem 0.6rem',
                        borderRadius: '15px',
                        fontSize: '0.8rem',
                        border: '1px solid #00d2d3'
                      }}>
                        {signal}
                      </span>
                    ))}
                  </div>
                </div>
                
                <div>
                <h4 style={{ color: '#00d4d3', marginBottom: '0.5rem' }}>Affected Systems</h4>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                  {selectedAlert.affected_systems.map((system, idx) => (
                    <span key={idx} style={{
                      backgroundColor: 'rgba(255, 71, 87, 0.1)',
                      color: '#ff4757',
                      padding: '0.3rem 0.6rem',
                      borderRadius: '15px',
                      fontSize: '0.8rem',
                      border: '1px solid #ff4757'
                    }}>
                      {system}
                    </span>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', padding: '2rem', color: '#a8b2d1', backgroundColor: 'rgba(26, 31, 58, 0.5)', borderRadius: '8px', border: '2px solid rgba(74, 158, 255, 0.3)' }}>
              <Info style={{ fontSize: '3rem', marginBottom: '1rem', color: '#4a9eff' }} />
              <p style={{ fontSize: '1rem', fontWeight: 'bold' }}>Click an alert in the table above to view detailed threat analysis</p>
            </div>
          )}
        </div>
          
         </div>
      </div>

      {/* Threat Testing Container */}
      <div style={{ padding: '0 1rem', marginBottom: '1rem' }}>
        <div className="panel" style={{
          background: 'linear-gradient(145deg, rgba(15, 23, 42, 0.95) 0%, rgba(30, 41, 59, 0.9) 50%, rgba(26, 31, 58, 0.85) 100%)',
          border: '2px solid transparent',
          borderRadius: '20px',
          boxShadow: '0 20px 60px rgba(0, 0, 0, 0.4), 0 0 0 1px rgba(74, 158, 255, 0.1), inset 0 1px 0 rgba(255, 255, 255, 0.1)',
          position: 'relative',
          overflow: 'hidden'
        }}>
          {/* Animated background effect */}
          <div style={{
            position: 'absolute',
            top: 0,
            left: 0,
            right: 0,
            height: '2px',
            background: 'linear-gradient(90deg, transparent, #00ff88, transparent)',
            animation: 'shimmer 3s infinite'
          }} />
          
          <div style={{
            position: 'absolute',
            top: '50%',
            left: '50%',
            transform: 'translate(-50%, -50%)',
            width: '300px',
            height: '300px',
            background: 'radial-gradient(circle, rgba(0, 255, 136, 0.05) 0%, transparent 70%)',
            borderRadius: '50%',
            pointerEvents: 'none'
          }} />
          
          <div style={{ position: 'relative', zIndex: 1 }}>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              marginBottom: '2rem',
              padding: '1.5rem',
              background: 'linear-gradient(135deg, rgba(0, 255, 136, 0.1) 0%, rgba(74, 158, 255, 0.05) 100%)',
              borderRadius: '16px',
              border: '1px solid rgba(0, 255, 136, 0.2)',
              backdropFilter: 'blur(10px)'
            }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '1rem' }}>
                <div style={{
                  width: '60px',
                  height: '60px',
                  background: 'linear-gradient(135deg, #00ff88 0%, #00d4d3 100%)',
                  borderRadius: '50%',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  boxShadow: '0 8px 24px rgba(0, 255, 136, 0.4)',
                  animation: 'pulse 2s infinite'
                }}>
                  <Shield style={{ 
                    color: '#0f172a',
                    fontSize: '28px',
                    filter: 'drop-shadow(0 2px 4px rgba(0, 0, 0, 0.2))'
                  }} />
                </div>
                <div>
                  <h3 style={{ 
                    margin: 0,
                    color: '#00ff88', 
                    fontSize: '1.6rem', 
                    fontWeight: 'bold',
                    textShadow: '0 2px 8px rgba(0, 255, 136, 0.4)',
                    letterSpacing: '0.5px'
                  }}>
                    Advanced Threat Testing
                  </h3>
                  <p style={{
                    margin: '0.25rem 0 0 0',
                    color: '#a8b2d1',
                    fontSize: '1rem',
                    fontWeight: '500',
                    opacity: 0.9
                  }}>
                    6-Step AI Detection System
                  </p>
                </div>
              </div>
              
              <div style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                padding: '0.5rem 1rem',
                background: 'rgba(0, 255, 136, 0.1)',
                border: '1px solid rgba(0, 255, 136, 0.3)',
                borderRadius: '20px'
              }}>
                <div style={{
                  width: '8px',
                  height: '8px',
                  background: '#00ff88',
                  borderRadius: '50%',
                  animation: 'blink 2s infinite'
                }} />
                <span style={{ color: '#00ff88', fontSize: '0.9rem', fontWeight: 'bold' }}>
                  SYSTEM ACTIVE
                </span>
              </div>
            </div>
          
          {/* Live Simulation Controls */}
          <div style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: '1.5rem',
            padding: '1rem',
            background: 'linear-gradient(135deg, rgba(0, 255, 136, 0.1) 0%, rgba(74, 158, 255, 0.05) 100%)',
            borderRadius: '12px',
            border: '1px solid rgba(0, 255, 136, 0.2)'
          }}>
            <div style={{
              display: 'flex',
              alignItems: 'center',
              gap: '1rem'
            }}>
              <div style={{
                width: '12px',
                height: '12px',
                background: isConnected ? '#00ff88' : '#ff4757',
                borderRadius: '50%',
                boxShadow: isConnected ? '0 0 12px rgba(0, 255, 136, 0.6)' : '0 0 12px rgba(255, 71, 87, 0.6)',
                animation: isConnected ? 'pulse 2s infinite' : 'none'
              }} />
              <div>
                <div style={{ 
                  color: '#00ff88', 
                  fontSize: '1rem', 
                  fontWeight: 'bold',
                  marginBottom: '0.2rem'
                }}>
                  Live Simulation {isConnected ? 'Active' : 'Inactive'}
                </div>
                <div style={{ 
                  color: '#a8b2d1', 
                  fontSize: '0.8rem',
                  opacity: 0.8
                }}>
                  Real-time threat generation every 3-5 seconds
                </div>
              </div>
            </div>
            
            <div style={{
              display: 'flex',
              gap: '0.5rem'
            }}>
              <button
                onClick={() => {
                  const currentTime = new Date();
                  const timestamp = currentTime.toLocaleString();
                  
                  const newAlert: Alert = {
                    id: Date.now(),
                    timestamp: timestamp,
                    threat_type: 'Manual Test Threat',
                    severity: 'high',
                    source_ip: '192.168.1.' + Math.floor(Math.random() * 255),
                    target_system: 'test_system',
                    status: 'active',
                    anomaly_score: 0.9,
                    confidence_score: 0.95,
                    is_false_positive: false,
                    explanation: `Manual test threat generated at ${timestamp}`,
                    signals: ['MANUAL_TEST', 'USER_GENERATED'],
                    affected_systems: ['test_system']
                  };
                  
                  setAlerts(prev => [newAlert, ...prev.slice(0, 9)]);
                  setStats(prev => ({
                    ...prev,
                    total_alerts: prev.total_alerts + 1,
                    active_threats: prev.active_threats + 1,
                    high_alerts: prev.high_alerts + 1
                  }));
                }}
                style={{
                  padding: '0.5rem 1rem',
                  background: 'linear-gradient(135deg, #ffaa00 0%, #ff8800 100%)',
                  border: 'none',
                  borderRadius: '8px',
                  color: '#000',
                  fontSize: '0.9rem',
                  fontWeight: 'bold',
                  cursor: 'pointer',
                  transition: 'all 0.3s ease'
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.transform = 'translateY(-2px)';
                  e.currentTarget.style.boxShadow = '0 4px 12px rgba(255, 170, 0, 0.4)';
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.transform = 'translateY(0)';
                  e.currentTarget.style.boxShadow = 'none';
                }}
              >
                Generate Test Alert
              </button>
              
              <button
                onClick={() => {
                  setAlerts([]);
                  setStats({
                    total_alerts: 0,
                    active_threats: 0,
                    critical_alerts: 0,
                    high_alerts: 0,
                    medium_alerts: 0,
                    low_alerts: 0,
                    false_positives: 0,
                    events_per_second: 0
                  });
                }}
                style={{
                  padding: '0.5rem 1rem',
                  background: 'linear-gradient(135deg, #ff4757 0%, #ff3333 100%)',
                  border: 'none',
                  borderRadius: '8px',
                  color: '#fff',
                  fontSize: '0.9rem',
                  fontWeight: 'bold',
                  cursor: 'pointer',
                  transition: 'all 0.3s ease'
                }}
                onMouseEnter={(e) => {
                  e.currentTarget.style.transform = 'translateY(-2px)';
                  e.currentTarget.style.boxShadow = '0 4px 12px rgba(255, 71, 87, 0.4)';
                }}
                onMouseLeave={(e) => {
                  e.currentTarget.style.transform = 'translateY(0)';
                  e.currentTarget.style.boxShadow = 'none';
                }}
              >
                Clear All
              </button>
            </div>
          </div>
          
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1.5rem', marginTop: '1rem' }}>
            
            {/* Input Form */}
            <div style={{
              background: 'linear-gradient(135deg, rgba(26, 31, 58, 0.6) 0%, rgba(15, 23, 42, 0.8) 100%)',
              borderRadius: '16px',
              padding: '1.5rem',
              border: '1px solid rgba(74, 158, 255, 0.2)',
              boxShadow: 'inset 0 2px 8px rgba(0, 0, 0, 0.3)'
            }}>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                marginBottom: '1.5rem'
              }}>
                <div style={{
                  width: '8px',
                  height: '8px',
                  background: '#00ff88',
                  borderRadius: '50%',
                  boxShadow: '0 0 8px rgba(0, 255, 136, 0.6)'
                }} />
                <h4 style={{ 
                  color: '#ffffff', 
                  margin: 0,
                  fontSize: '1.1rem',
                  fontWeight: '600',
                  letterSpacing: '0.3px'
                }}>
                  Create Custom Threat Event
                </h4>
              </div>
              
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '1rem' }}>
                
                <div>
                  <label style={{ 
                    display: 'block', 
                    marginBottom: '0.5rem', 
                    color: '#00ff88', 
                    fontSize: '0.85rem',
                    fontWeight: '500',
                    letterSpacing: '0.5px'
                  }}>
                    User ID
                  </label>
                  <input 
                    type="text"
                    value={threatTestForm.user_id}
                    onChange={(e) => setThreatTestForm({...threatTestForm, user_id: e.target.value})}
                    placeholder="e.g., attacker_01"
                    style={{ 
                      width: '100%', 
                      padding: '0.75rem', 
                      backgroundColor: 'rgba(15, 23, 42, 0.8)', 
                      color: '#ffffff',
                      border: '2px solid rgba(74, 158, 255, 0.3)',
                      borderRadius: '8px',
                      fontSize: '0.9rem',
                      transition: 'all 0.3s ease',
                      outline: 'none'
                    }}
                    onFocus={(e) => {
                      e.target.style.borderColor = '#00ff88';
                      e.target.style.boxShadow = '0 0 12px rgba(0, 255, 136, 0.3)';
                    }}
                    onBlur={(e) => {
                      e.target.style.borderColor = 'rgba(74, 158, 255, 0.3)';
                      e.target.style.boxShadow = 'none';
                    }}
                  />
                </div>
                
                <div>
                  <label style={{ 
                    display: 'block', 
                    marginBottom: '0.5rem', 
                    color: '#00ff88', 
                    fontSize: '0.85rem',
                    fontWeight: '500',
                    letterSpacing: '0.5px'
                  }}>
                    Role
                  </label>
                  <select 
                    value={threatTestForm.role}
                    onChange={(e) => setThreatTestForm({...threatTestForm, role: e.target.value})}
                    style={{ 
                      width: '100%', 
                      padding: '0.75rem', 
                      backgroundColor: 'rgba(15, 23, 42, 0.8)', 
                      color: '#ffffff',
                      border: '2px solid rgba(74, 158, 255, 0.3)',
                      borderRadius: '8px',
                      fontSize: '0.9rem',
                      transition: 'all 0.3s ease',
                      outline: 'none',
                      cursor: 'pointer'
                    }}
                    onFocus={(e) => {
                      e.target.style.borderColor = '#00ff88';
                      e.target.style.boxShadow = '0 0 12px rgba(0, 255, 136, 0.3)';
                    }}
                    onBlur={(e) => {
                      e.target.style.borderColor = 'rgba(74, 158, 255, 0.3)';
                      e.target.style.boxShadow = 'none';
                    }}
                  >
                    <option value="admin">Admin</option>
                    <option value="manager">Manager</option>
                    <option value="employee">Employee</option>
                    <option value="developer">Developer</option>
                    <option value="guest">Guest</option>
                  </select>
                </div>
                
                <div>
                  <label style={{ 
                    display: 'block', 
                    marginBottom: '0.5rem', 
                    color: '#00ff88', 
                    fontSize: '0.85rem',
                    fontWeight: '500',
                    letterSpacing: '0.5px'
                  }}>
                    IP Address
                  </label>
                  <input 
                    type="text"
                    value={threatTestForm.ip_address}
                    onChange={(e) => setThreatTestForm({...threatTestForm, ip_address: e.target.value})}
                    placeholder="e.g., 192.168.1.100"
                    style={{ 
                      width: '100%', 
                      padding: '0.75rem', 
                      backgroundColor: 'rgba(15, 23, 42, 0.8)', 
                      color: '#ffffff',
                      border: '2px solid rgba(74, 158, 255, 0.3)',
                      borderRadius: '8px',
                      fontSize: '0.9rem',
                      transition: 'all 0.3s ease',
                      outline: 'none'
                    }}
                    onFocus={(e) => {
                      e.target.style.borderColor = '#00ff88';
                      e.target.style.boxShadow = '0 0 12px rgba(0, 255, 136, 0.3)';
                    }}
                    onBlur={(e) => {
                      e.target.style.borderColor = 'rgba(74, 158, 255, 0.3)';
                      e.target.style.boxShadow = 'none';
                    }}
                  />
                </div>
                
                <div>
                  <label style={{ 
                    display: 'block', 
                    marginBottom: '0.5rem', 
                    color: '#00ff88', 
                    fontSize: '0.85rem',
                    fontWeight: '500',
                    letterSpacing: '0.5px'
                  }}>
                    Device ID
                  </label>
                  <input 
                    type="text"
                    value={threatTestForm.device_id}
                    onChange={(e) => setThreatTestForm({...threatTestForm, device_id: e.target.value})}
                    placeholder="e.g., laptop_john"
                    style={{ 
                      width: '100%', 
                      padding: '0.75rem', 
                      backgroundColor: 'rgba(15, 23, 42, 0.8)', 
                      color: '#ffffff',
                      border: '2px solid rgba(74, 158, 255, 0.3)',
                      borderRadius: '8px',
                      fontSize: '0.9rem',
                      transition: 'all 0.3s ease',
                      outline: 'none'
                    }}
                    onFocus={(e) => {
                      e.target.style.borderColor = '#00ff88';
                      e.target.style.boxShadow = '0 0 12px rgba(0, 255, 136, 0.3)';
                    }}
                    onBlur={(e) => {
                      e.target.style.borderColor = 'rgba(74, 158, 255, 0.3)';
                      e.target.style.boxShadow = 'none';
                    }}
                  />
                </div>
                
                <div>
                  <label style={{ display: 'block', marginBottom: '0.3rem', color: '#a8b2d1', fontSize: '0.9rem' }}>Target System:</label>
                  <select 
                    value={threatTestForm.system}
                    onChange={(e) => setThreatTestForm({...threatTestForm, system: e.target.value})}
                    style={{ 
                      width: '100%', 
                      padding: '0.4rem', 
                      backgroundColor: '#232946', 
                      color: '#ffffff',
                      border: '1px solid #2a2e4a',
                      borderRadius: '4px',
                      fontSize: '0.9rem'
                    }}
                  >
                    <option value="">Select System</option>
                    <option value="hr_system">HR System</option>
                    <option value="finance_system">Finance System</option>
                    <option value="database">Database</option>
                    <option value="admin_panel">Admin Panel</option>
                    <option value="file_server">File Server</option>
                    <option value="development">Development</option>
                    <option value="public">Public</option>
                  </select>
                </div>
                
                <div>
                  <label style={{ display: 'block', marginBottom: '0.3rem', color: '#a8b2d1', fontSize: '0.9rem' }}>Action:</label>
                  <select 
                    value={threatTestForm.action}
                    onChange={(e) => setThreatTestForm({...threatTestForm, action: e.target.value})}
                    style={{ 
                      width: '100%', 
                      padding: '0.4rem', 
                      backgroundColor: '#232946', 
                      color: '#ffffff',
                      border: '1px solid #2a2e4a',
                      borderRadius: '4px',
                      fontSize: '0.9rem'
                    }}
                  >
                    <option value="login">Login</option>
                    <option value="logout">Logout</option>
                    <option value="read">Read</option>
                    <option value="write">Write</option>
                    <option value="delete">Delete</option>
                    <option value="download">Download</option>
                    <option value="upload">Upload</option>
                    <option value="access">Access</option>
                  </select>
                </div>
                
                <div>
                  <label style={{ display: 'block', marginBottom: '0.3rem', color: '#a8b2d1', fontSize: '0.9rem' }}>Data Size (bytes):</label>
                  <input 
                    type="number"
                    value={threatTestForm.data_size}
                    onChange={(e) => setThreatTestForm({...threatTestForm, data_size: parseInt(e.target.value) || 0})}
                    placeholder="e.g., 1024"
                    style={{ 
                      width: '100%', 
                      padding: '0.4rem', 
                      backgroundColor: '#232946', 
                      color: '#ffffff',
                      border: '1px solid #2a2e4a',
                      borderRadius: '4px',
                      fontSize: '0.9rem'
                    }}
                  />
                </div>
                
                <div>
                  <label style={{ display: 'block', marginBottom: '0.3rem', color: '#a8b2d1', fontSize: '0.9rem' }}>Session ID:</label>
                  <input 
                    type="text"
                    value={threatTestForm.session_id}
                    onChange={(e) => setThreatTestForm({...threatTestForm, session_id: e.target.value})}
                    placeholder="e.g., sess_001"
                    style={{ 
                      width: '100%', 
                      padding: '0.4rem', 
                      backgroundColor: '#232946', 
                      color: '#ffffff',
                      border: '1px solid #2a2e4a',
                      borderRadius: '4px',
                      fontSize: '0.9rem'
                    }}
                  />
                </div>
                
                <div style={{ gridColumn: 'span 2' }}>
                  <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', marginBottom: '0.3rem', color: '#a8b2d1', fontSize: '0.9rem' }}>
                    <input 
                      type="checkbox"
                      checked={threatTestForm.success}
                      onChange={(e) => setThreatTestForm({...threatTestForm, success: e.target.checked})}
                      style={{ width: 'auto' }}
                    />
                    Action Successful
                  </label>
                </div>
                
              </div>
              
              <button 
                className="button primary"
                onClick={handleThreatTest}
                disabled={!threatTestForm.user_id || !threatTestForm.ip_address || !threatTestForm.system || threatTestLoading}
                style={{ 
                  marginTop: '1.5rem', 
                  width: '100%', 
                  padding: '1rem',
                  background: threatTestLoading 
                    ? 'linear-gradient(135deg, #64748b 0%, #475569 100%)'
                    : 'linear-gradient(135deg, #00ff88 0%, #00d4d3 100%)',
                  border: 'none',
                  borderRadius: '12px',
                  color: '#0f172a',
                  fontSize: '1rem',
                  fontWeight: 'bold',
                  cursor: threatTestLoading ? 'not-allowed' : 'pointer',
                  transition: 'all 0.3s ease',
                  boxShadow: threatTestLoading 
                    ? '0 4px 12px rgba(100, 116, 139, 0.3)'
                    : '0 8px 24px rgba(0, 255, 136, 0.4)',
                  textTransform: 'uppercase',
                  letterSpacing: '1px',
                  position: 'relative',
                  overflow: 'hidden'
                }}
                onMouseEnter={(e) => {
                  if (!threatTestLoading) {
                    e.target.style.transform = 'translateY(-2px)';
                    e.target.style.boxShadow = '0 12px 32px rgba(0, 255, 136, 0.5)';
                  }
                }}
                onMouseLeave={(e) => {
                  if (!threatTestLoading) {
                    e.target.style.transform = 'translateY(0)';
                    e.target.style.boxShadow = '0 8px 24px rgba(0, 255, 136, 0.4)';
                  }
                }}
              >
                {threatTestLoading ? (
                  <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}>
                    <div style={{
                      width: '16px',
                      height: '16px',
                      border: '2px solid #0f172a',
                      borderTop: '2px solid transparent',
                      borderRadius: '50%',
                      animation: 'spin 1s linear infinite'
                    }} />
                    Analyzing Threat...
                  </span>
                ) : (
                  <span style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.5rem' }}>
                    <Shield style={{ fontSize: '18px' }} />
                    Test Threat Detection
                  </span>
                )}
              </button>
              
              <div style={{ 
                marginTop: '1.5rem', 
                padding: '1rem', 
                background: 'linear-gradient(135deg, rgba(0, 255, 136, 0.1) 0%, rgba(74, 158, 255, 0.05) 100%)', 
                borderRadius: '12px',
                border: '1px solid rgba(0, 255, 136, 0.2)'
              }}>
                <div style={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: '0.5rem',
                  marginBottom: '0.75rem'
                }}>
                  <div style={{
                    width: '6px',
                    height: '6px',
                    background: '#00ff88',
                    borderRadius: '50%',
                    boxShadow: '0 0 6px rgba(0, 255, 136, 0.6)'
                  }} />
                  <h5 style={{ 
                    color: '#00ff88', 
                    margin: 0,
                    fontSize: '0.9rem',
                    fontWeight: '600',
                    letterSpacing: '0.5px'
                  }}>
                    Quick Test Scenarios
                  </h5>
                </div>
                <div style={{ fontSize: '0.8rem', lineHeight: '1.6' }}>
                  <div style={{ 
                    marginBottom: '0.5rem',
                    padding: '0.5rem',
                    background: 'rgba(255, 71, 87, 0.1)',
                    borderRadius: '6px',
                    borderLeft: '3px solid #ff4757'
                  }}>
                    <span style={{ color: '#ff4757', fontWeight: 'bold' }}>Zero-Day:</span> guest + admin_panel + delete
                  </div>
                  <div style={{ 
                    marginBottom: '0.5rem',
                    padding: '0.5rem',
                    background: 'rgba(255, 170, 0, 0.1)',
                    borderRadius: '6px',
                    borderLeft: '3px solid #ffaa00'
                  }}>
                    <span style={{ color: '#ffaa00', fontWeight: 'bold' }}>Data Exfiltration:</span> employee + finance_system + download + 50000000
                  </div>
                  <div style={{ 
                    marginBottom: '0.5rem',
                    padding: '0.5rem',
                    background: 'rgba(0, 212, 211, 0.1)',
                    borderRadius: '6px',
                    borderLeft: '3px solid #00d4d3'
                  }}>
                    <span style={{ color: '#00d4d3', fontWeight: 'bold' }}>Privilege Escalation:</span> employee + database + write
                  </div>
                </div>
              </div>
            </div>
            
            {/* Results Display */}
            <div style={{
              background: 'linear-gradient(135deg, rgba(26, 31, 58, 0.6) 0%, rgba(15, 23, 42, 0.8) 100%)',
              borderRadius: '16px',
              padding: '1.5rem',
              border: '1px solid rgba(74, 158, 255, 0.2)',
              boxShadow: 'inset 0 2px 8px rgba(0, 0, 0, 0.3)'
            }}>
              <div style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                marginBottom: '1.5rem'
              }}>
                <div style={{
                  width: '8px',
                  height: '8px',
                  background: '#00ff88',
                  borderRadius: '50%',
                  boxShadow: '0 0 8px rgba(0, 255, 136, 0.6)'
                }} />
                <h4 style={{ 
                  color: '#ffffff', 
                  margin: 0,
                  fontSize: '1.1rem',
                  fontWeight: '600',
                  letterSpacing: '0.3px'
                }}>
                  Detection Results
                </h4>
              </div>
              
              {threatTestLoading ? (
                <div style={{ textAlign: 'center', padding: '3rem 2rem', color: '#a8b2d1' }}>
                  <div style={{
                    width: '60px',
                    height: '60px',
                    margin: '0 auto 1.5rem',
                    border: '3px solid rgba(0, 255, 136, 0.3)',
                    borderTop: '3px solid #00ff88',
                    borderRadius: '50%',
                    animation: 'spin 1s linear infinite'
                  }} />
                  <div style={{ fontSize: '1.2rem', fontWeight: 'bold', marginBottom: '1rem', color: '#00ff88' }}>
                    Running 6-Step Analysis...
                  </div>
                  <div style={{ fontSize: '0.9rem', lineHeight: '1.8', opacity: 0.8 }}>
                    <div style={{ marginBottom: '0.5rem' }}>
                      <span style={{ color: '#00ff88' }}>1.</span> Event Input
                    </div>
                    <div style={{ marginBottom: '0.5rem' }}>
                      <span style={{ color: '#00ff88' }}>2.</span> Anomaly Detection
                    </div>
                    <div style={{ marginBottom: '0.5rem' }}>
                      <span style={{ color: '#00ff88' }}>3.</span> Rule-Based Detection
                    </div>
                    <div style={{ marginBottom: '0.5rem' }}>
                      <span style={{ color: '#00ff88' }}>4.</span> RBAC Check
                    </div>
                    <div style={{ marginBottom: '0.5rem' }}>
                      <span style={{ color: '#00ff88' }}>5.</span> Correlation
                    </div>
                    <div style={{ marginBottom: '0.5rem' }}>
                      <span style={{ color: '#00ff88' }}>6.</span> Scoring & Decision
                    </div>
                  </div>
                </div>
              ) : threatTestResult ? (
                <div>
                  {threatTestResult.error ? (
                    <div style={{ 
                      padding: '1.5rem', 
                      background: 'linear-gradient(135deg, rgba(255, 71, 87, 0.2) 0%, rgba(255, 71, 87, 0.1) 100%)', 
                      color: '#ff4757', 
                      borderRadius: '12px',
                      border: '1px solid rgba(255, 71, 87, 0.3)',
                      textAlign: 'center',
                      fontWeight: 'bold'
                    }}>
                      Error: {threatTestResult.error}
                    </div>
                  ) : (
                    <div style={{ 
                      background: 'linear-gradient(135deg, rgba(26, 31, 58, 0.4) 0%, rgba(15, 23, 42, 0.6) 100%)', 
                      borderRadius: '12px', 
                      padding: '1.5rem',
                      border: '1px solid rgba(74, 158, 255, 0.2)'
                    }}>
                      
                      {/* Threat Level */}
                      <div style={{ marginBottom: '1.5rem' }}>
                        <div style={{ 
                          color: '#a8b2d1', 
                          fontSize: '0.85rem', 
                          marginBottom: '0.5rem',
                          fontWeight: '500',
                          letterSpacing: '0.5px'
                        }}>
                          THREAT LEVEL
                        </div>
                        <div style={{ 
                          padding: '1rem', 
                          background: threatTestResult.threat_level === 'Critical' ? 'linear-gradient(135deg, rgba(255, 71, 87, 0.2) 0%, rgba(255, 71, 87, 0.1) 100%)' :
                                     threatTestResult.threat_level === 'High' ? 'linear-gradient(135deg, rgba(255, 170, 0, 0.2) 0%, rgba(255, 170, 0, 0.1) 100%)' :
                                     threatTestResult.threat_level === 'Medium' ? 'linear-gradient(135deg, rgba(0, 212, 211, 0.2) 0%, rgba(0, 212, 211, 0.1) 100%)' : 
                                     'linear-gradient(135deg, rgba(0, 255, 136, 0.2) 0%, rgba(0, 255, 136, 0.1) 100%)',
                          border: '2px solid ' + 
                            (threatTestResult.threat_level === 'Critical' ? '#ff4757' :
                             threatTestResult.threat_level === 'High' ? '#ffaa00' :
                             threatTestResult.threat_level === 'Medium' ? '#00d4d3' : '#00ff88'),
                          color: 
                            (threatTestResult.threat_level === 'Critical' ? '#ff4757' :
                             threatTestResult.threat_level === 'High' ? '#ffaa00' :
                             threatTestResult.threat_level === 'Medium' ? '#00d4d3' : '#00ff88'),
                          borderRadius: '12px',
                          fontWeight: 'bold',
                          textAlign: 'center',
                          fontSize: '1.3rem',
                          textTransform: 'uppercase',
                          letterSpacing: '2px',
                          boxShadow: '0 4px 16px rgba(0, 0, 0, 0.3)'
                        }}>
                          {threatTestResult.threat_level}
                        </div>
                      </div>
                      
                      {/* Confidence Score */}
                      <div style={{ marginBottom: '1rem' }}>
                        <div style={{ color: '#a8b2d1', fontSize: '0.8rem', marginBottom: '0.3rem' }}>Confidence Score:</div>
                        <div style={{ 
                          padding: '0.5rem', 
                          backgroundColor: '#1a1f3a', 
                          borderRadius: '4px',
                          textAlign: 'center'
                        }}>
                          <div style={{ fontSize: '2rem', fontWeight: 'bold', color: '#00ff88' }}>
                            {threatTestResult.confidence_score}%
                          </div>
                          <div style={{ fontSize: '0.7rem', color: '#a8b2d1' }}>
                            {threatTestResult.confidence_score >= 80 ? 'Critical Confidence' :
                             threatTestResult.confidence_score >= 60 ? 'High Confidence' :
                             threatTestResult.confidence_score >= 40 ? 'Medium Confidence' : 'Low Confidence'}
                          </div>
                        </div>
                      </div>
                      
                      {/* Classification */}
                      <div style={{ marginBottom: '1rem' }}>
                        <div style={{ color: '#a8b2d1', fontSize: '0.8rem', marginBottom: '0.3rem' }}>Threat Classification:</div>
                        <div style={{ 
                          padding: '0.5rem', 
                          backgroundColor: '#232946', 
                          color: '#ffffff',
                          borderRadius: '4px',
                          textAlign: 'center',
                          fontWeight: 'bold'
                        }}>
                          {threatTestResult.classification}
                        </div>
                      </div>
                      
                      {/* Is Threat */}
                      <div style={{ marginBottom: '1rem' }}>
                        <div style={{ color: '#a8b2d1', fontSize: '0.8rem', marginBottom: '0.3rem' }}>Threat Detected:</div>
                        <div style={{ 
                          padding: '0.5rem', 
                          backgroundColor: threatTestResult.is_threat ? '#00ff88' : '#ff4757',
                          color: '#000',
                          borderRadius: '4px',
                          textAlign: 'center',
                          fontWeight: 'bold'
                        }}>
                          {threatTestResult.is_threat ? 'YES - THREAT DETECTED' : 'NO - NORMAL ACTIVITY'}
                        </div>
                      </div>
                      
                      {/* Recommended Actions */}
                      {threatTestResult.recommended_actions && threatTestResult.recommended_actions.length > 0 && (
                        <div>
                          <div style={{ color: '#a8b2d1', fontSize: '0.8rem', marginBottom: '0.3rem' }}>Recommended Actions:</div>
                          <div style={{ backgroundColor: '#1a1f3a', borderRadius: '4px', padding: '0.5rem' }}>
                            {threatTestResult.recommended_actions.slice(0, 3).map((action: string, idx: number) => (
                              <div key={idx} style={{ 
                                color: '#ffffff', 
                                fontSize: '0.8rem', 
                                marginBottom: '0.2rem',
                                paddingLeft: '1rem',
                                position: 'relative'
                              }}>
                                <span style={{ position: 'absolute', left: '0', color: '#00ff88' }}>»</span>
                                {action}
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                      
                      {/* Event Processed */}
                      <div style={{ marginTop: '1rem', padding: '0.5rem', backgroundColor: 'rgba(74, 158, 255, 0.1)', borderRadius: '4px' }}>
                        <div style={{ color: '#4a9eff', fontSize: '0.7rem', fontWeight: 'bold' }}>Event Processed:</div>
                        <div style={{ fontSize: '0.7rem', color: '#a8b2d1' }}>
                          User: {threatTestResult.event_processed?.user_id} | 
                          Role: {threatTestResult.event_processed?.role} | 
                          Action: {threatTestResult.event_processed?.action} | 
                          System: {threatTestResult.event_processed?.system}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div style={{ textAlign: 'center', padding: '2rem', color: '#64748b' }}>
                  <div>Fill in the form and click "Test Threat Detection"</div>
                  <div style={{ fontSize: '0.8rem', marginTop: '0.5rem' }}>
                    See how the 6-step system analyzes your custom threat event
                  </div>
                </div>
              )}
            </div>
            </div>
          </div>
        </div>
      </div>

      
      {/* Footer */}
      <div className="footer" style={{ 
        padding: '2rem', 
        textAlign: 'center', 
        color: '#a8b2d1',
        borderTop: '1px solid rgba(74, 158, 255, 0.2)'
      }}>
        <div style={{ fontSize: '0.9rem' }}>
          Powered by AI Threat Detection System | Last refresh: {new Date().toLocaleString()}
        </div>
      </div>
    </div>
  );
}

export default App;

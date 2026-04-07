"""
SentinelAI HTML Report Generator
Generates user-friendly HTML reports with threat assessment
"""

import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List
from app.core.config import LLM_MODEL, LLM_API_KEY


class HTMLReportGenerator:
    """Generates beautiful, user-friendly HTML reports"""
    
    def __init__(self):
        # Category colors for timeline and bars
        self.colors = {
            "process": "#3b82f6",     # Blue
            "file": "#f59e0b",        # Amber
            "network": "#10b981",     # Emerald
            "persistence": "#ef4444", # Red
            "config": "#8b5cf6",      # Violet
            "critical": "#991b1b",    # Dark Red
            "high": "#dc2626",        # Red
            "medium": "#ea580c",      # Orange
            "low": "#64748b"          # Slate
        }
    
    def generate(self, report: Dict[str, Any], output_path: str = None) -> str:
        """
        Generate HTML report from JSON sandbox report
        
        Args:
            report: Sandbox observation report
            output_path: Optional path to save HTML file
            
        Returns:
            HTML content as string
        """
        # Extract threat assessment from report
        threat_assessment = report.get("threat_assessment", {})
        suspicious_behaviors = report.get("suspicious_behaviors", {})
        
        # Get threat level info
        threat_level = self._get_threat_level_info(threat_assessment.get("threat_level", "Safe"))
        
        # Get AI Explanation
        ai_explanation = self._get_gemini_explanation(suspicious_behaviors)
        
        # Generate HTML
        html = self._generate_html(report, threat_assessment, threat_level, suspicious_behaviors, ai_explanation)
        
        # Save if output path provided
        if output_path:
            Path(output_path).write_text(html)
        
        return html
    
    def _get_gemini_explanation(self, suspicious_behaviors: Dict[str, Any]) -> str:
        import os
        try:
            import google.generativeai as genai
        except ImportError:
            return "Please install 'google-generativeai' to enable AI explanations."
        
        api_key = LLM_API_KEY
        if not api_key:
            return "GEMINI_API_KEY environment variable is not set. Please set it to enable AI explanations."
        
        try:
            genai.configure(api_key=api_key)
            model = genai.GenerativeModel(LLM_MODEL)
            
            behaviors_list = suspicious_behaviors.get("behaviors", [])
            if not behaviors_list:
                return "No suspicious behaviors detected to analyze."
            
            prompt = f"Translate these malware sandbox behaviors into a single, VERY brief paragraph (max 2-3 sentences) explaining exactly what this file is trying to do. Be direct and concise. Do NOT use introductory filler. Start directly with the summary:\n{json.dumps(behaviors_list, indent=2)}"
            
            response = model.generate_content(prompt)
            return response.text
        except Exception as e:
            error_msg = str(e)
            if "429" in error_msg or "quota" in error_msg.lower():
                return "RATE LIMIT EXCEEDED: Your Gemini API quota for the day has been reached. Please check your plan at ai.google.dev or try again later."
            elif "400" in error_msg or "invalid" in error_msg.lower():
                return "INVALID API KEY: The Gemini API key provided is invalid. Please check your .env file."
            return f"Error generating explanation: {error_msg}"
    
    def _get_threat_level_info(self, level: str) -> Dict[str, str]:
        """Get visual info for threat level. Matches against the actual strings produced by the classifier."""
        level_upper = level.upper()
        
        if "CRITICAL" in level_upper:
            return {"color": "linear-gradient(135deg, #991b1b 0%, #7f1d1d 100%)", "label": "MALWARE DETECTED", "icon": "🚨", "verdict": "CRITICAL MALWARE — DO NOT EXECUTE"}
        elif "HIGH" in level_upper:
            return {"color": "linear-gradient(135deg, #ef4444 0%, #dc2626 100%)", "label": "MALWARE DETECTED", "icon": "🚨", "verdict": "MALWARE — NOT SAFE TO EXECUTE"}
        elif "MEDIUM" in level_upper:
            return {"color": "linear-gradient(135deg, #f97316 0%, #ea580c 100%)", "label": "POTENTIAL MALWARE", "icon": "⚠️", "verdict": "SUSPICIOUS ACTIVITY"}
        elif "LOW" in level_upper:
            return {"color": "linear-gradient(135deg, #fbbf24 0%, #f59e0b 100%)", "label": "LOW RISK", "icon": "⚠️", "verdict": "EXECUTE WITH CAUTION"}
        else:
            return {"color": "linear-gradient(135deg, #10b981 0%, #059669 100%)", "label": "SAFE", "icon": "✅", "verdict": "SAFE TO EXECUTE"}
    
    def _generate_html(
        self, 
        report: Dict[str, Any], 
        threat_assessment: Dict[str, Any],
        threat_level: Dict[str, Any],
        suspicious_behaviors: Dict[str, Any],
        ai_explanation: str
    ) -> str:
        """Generate the complete HTML document"""
        
        file_info = report.get("file_info", {})
        exec_info = report.get("execution_info", {})
        summary = report.get("summary", {})
        
        # Format timestamps
        scan_time = datetime.fromisoformat(exec_info.get("start_time", "")).strftime("%B %d, %Y at %I:%M %p")
        
        # Get data from threat assessment
        malware_type = threat_assessment.get("malware_type", "Unknown")
        description = threat_assessment.get("description", "No analysis available")
        impact = threat_assessment.get("impact", "Unknown impact")
        recommendations = threat_assessment.get("recommendations", [])
        confidence = threat_assessment.get("confidence", 0)
        
        
        # Build CSS blocks
        css_root = ":root {"
        for key, color in self.colors.items():
            css_root += f"--color-{key}: {color};"
        css_root += "}"
        
        # Prepare components
        timeline_html = self._generate_timeline_html(report.get("events", []))
        ioc_html = self._generate_ioc_section(report)
        score_breakdown_html = self._generate_score_breakdown_html(threat_assessment)
        characteristics_html = self._generate_characteristics_html(threat_assessment.get("matched_behaviors", []))
        
        html = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SentinelAI Security Report - {file_info.get('name', 'Unknown')}</title>
    <style>
        {css_root}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background-color: #f1f5f9;
            color: #1e293b;
            padding: 20px;
            line-height: 1.5;
        }}
        
        .container {{
            max-width: 1100px;
            margin: 0 auto;
            background: white;
            border-radius: 20px;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.1);
            overflow: hidden;
            display: grid;
            grid-template-columns: 1fr;
        }}
        
        .header {{
            background: linear-gradient(135deg, #1e293b 0%, #0f172a 100%);
            color: white;
            padding: 40px;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        
        .header-left h1 {{
            font-size: 2.2em;
            font-weight: 800;
            letter-spacing: -0.5px;
            margin-bottom: 5px;
        }}
        
        .header-left p {{
            opacity: 0.7;
            font-size: 1.1em;
        }}
        
        .header-right {{
            text-align: right;
        }}
        
        .header-right .scan-id {{
            font-family: monospace;
            background: rgba(255,255,255,0.1);
            padding: 5px 10px;
            border-radius: 5px;
            font-size: 0.9em;
        }}
        
        .content {{
            padding: 40px;
        }}
        
        /* Verdict Section */
        .verdict-banner {{
            background: {threat_level['color']};
            color: white;
            padding: 30px;
            border-radius: 16px;
            margin-bottom: 40px;
            display: flex;
            align-items: center;
            box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1);
        }}
        
        .verdict-icon {{
            font-size: 4em;
            margin-right: 30px;
        }}
        
        .verdict-details h2 {{
            font-size: 2.5em;
            font-weight: 900;
            margin-bottom: 5px;
            line-height: 1;
        }}
        
        .verdict-details .sub {{
            font-size: 1.2em;
            opacity: 0.9;
            font-weight: 500;
        }}
        
        /* Grid Layouts */
        .summary-grid {{
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 30px;
            margin-bottom: 40px;
        }}
        
        .section-box {{
            background: white;
            border: 1px solid #e2e8f0;
            border-radius: 16px;
            padding: 24px;
            margin-bottom: 30px;
        }}
        
        .section-title {{
            font-size: 1.4em;
            font-weight: 700;
            color: #0f172a;
            margin-bottom: 20px;
            display: flex;
            align-items: center;
        }}
        
        .section-title span {{
            margin-right: 10px;
        }}
        
        /* File Info Cards */
        .info-cards {{
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 15px;
        }}
        
        .card {{
            background: #f8fafc;
            padding: 15px;
            border-radius: 12px;
        }}
        
        .card .label {{
            font-size: 0.75em;
            text-transform: uppercase;
            font-weight: 600;
            color: #64748b;
            margin-bottom: 4px;
        }}
        
        .card .val {{
            font-weight: 700;
            color: #1e293b;
            word-break: break-all;
        }}
        
        /* Score Breakdown Bar */
        .score-bar-container {{
            margin-top: 20px;
        }}
        
        .score-bar {{
            height: 12px;
            background: #e2e8f0;
            border-radius: 6px;
            overflow: hidden;
            display: flex;
            margin-bottom: 10px;
        }}
        
        .score-segment {{
            height: 100%;
        }}
        
        .score-legend {{
            display: flex;
            flex-wrap: wrap;
            gap: 15px;
            font-size: 0.85em;
        }}
        
        .legend-item {{
            display: flex;
            align-items: center;
        }}
        
        .legend-dot {{
            width: 10px;
            height: 10px;
            border-radius: 50%;
            margin-right: 5px;
        }}
        
        /* Timeline */
        .timeline-container {{
            max-height: 500px;
            overflow-y: auto;
            padding-right: 10px;
        }}
        
        .timeline-item {{
            position: relative;
            padding-left: 30px;
            padding-bottom: 20px;
            border-left: 2px solid #e2e8f0;
        }}
        
        .timeline-item:last-child {{
            border-left: 2px solid transparent;
        }}
        
        .timeline-dot {{
            position: absolute;
            left: -7px;
            top: 0;
            width: 12px;
            height: 12px;
            border-radius: 50%;
            background: #cbd5e1;
            border: 2px solid white;
        }}
        
        .timeline-content {{
            background: #f8fafc;
            padding: 12px 15px;
            border-radius: 8px;
            font-size: 0.9em;
        }}
        
        .timeline-time {{
            font-family: monospace;
            color: #94a3b8;
            font-size: 0.8em;
            margin-bottom: 4px;
        }}
        
        .timeline-type {{
            font-weight: 700;
            text-transform: uppercase;
            font-size: 0.75em;
            margin-bottom: 4px;
        }}
        
        .timeline-desc {{
            color: #334155;
        }}
        
        /* IoC Selection */
        .ioc-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
            gap: 15px;
        }}
        
        .ioc-item {{
            background: #fff1f2;
            border: 1px solid #fecaca;
            padding: 10px;
            border-radius: 8px;
            font-size: 0.85em;
            word-break: break-all;
        }}
        
        .ioc-label {{
            font-weight: 700;
            color: #be123c;
            display: block;
            margin-bottom: 2px;
        }}
        
        /* AI Box */
        .ai-box {{
            background: #f5f3ff;
            border: 1px solid #ddd6fe;
            border-radius: 16px;
            padding: 24px;
        }}
        
        .ai-header {{
            display: flex;
            align-items: center;
            margin-bottom: 15px;
            color: #6b21a8;
            font-weight: 800;
        }}
        
        .ai-content {{
            color: #4c1d95;
            white-space: pre-wrap;
            line-height: 1.6;
        }}
        
        /* Stats Cells */
        .stat-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
            gap: 15px;
        }}
        
        .stat-cell {{
            text-align: center;
            padding: 15px;
            background: #f8fafc;
            border-radius: 12px;
        }}
        
        .stat-cell .num {{
            display: block;
            font-size: 1.8em;
            font-weight: 800;
            color: #0f172a;
        }}
        
        .stat-cell .lab {{
            font-size: 0.75em;
            color: #64748b;
            font-weight: 600;
            text-transform: uppercase;
        }}
        
        .footer {{
            padding: 30px;
            text-align: center;
            background: #f8fafc;
            border-top: 1px solid #e2e8f0;
            color: #94a3b8;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="header-left">
                <h1>🛡️ SentinelAI Security Report</h1>
                <p>Advanced Dynamic Analysis Verdict</p>
            </div>
            <div class="header-right">
                <div class="scan-id">UID: {report.get('scan_id', 'Unknown')[:13]}</div>
                <div style="margin-top: 5px; font-size: 0.8em; opacity: 0.6;">{scan_time}</div>
            </div>
        </div>
        
        <div class="content">
            <!-- Verdict Banner -->
            <div class="verdict-banner">
                <div class="verdict-icon">{threat_level['icon']}</div>
                <div class="verdict-details">
                    <div class="sub">VULNERABILITY ASSESSMENT</div>
                    <h2>{threat_level['verdict']}</h2>
                    <div class="sub">Classification: {malware_type}</div>
                </div>
            </div>
            
            <div class="summary-grid">
                <!-- File and Score Column -->
                <div>
                    <div class="section-box">
                        <div class="section-title"><span>📄</span> File Metadata</div>
                        <div class="info-cards">
                            <div class="card">
                                <div class="label">Name</div>
                                <div class="val">{file_info.get('name', 'Unknown')}</div>
                            </div>
                            <div class="card">
                                <div class="label">Size</div>
                                <div class="val">{self._format_size(file_info.get('size', 0))}</div>
                            </div>
                            <div class="card">
                                <div class="label">Extension</div>
                                <div class="val">{file_info.get('type', 'Portable Executable')}</div>
                            </div>
                            <div class="card">
                                <div class="label">Duration</div>
                                <div class="val">{exec_info.get('duration', 0):.2f}s</div>
                            </div>
                        </div>
                        
                        <!-- Risk score removed as per user request -->
                    </div>
                    
                    <div class="section-box">
                        <div class="section-title"><span>🔍</span> Threat Summary</div>
                        <div style="padding: 15px; background: #fff7ed; border-radius: 12px; border-left: 4px solid #f97316; margin-bottom: 20px; color: #9a3412;">
                            <strong>Description:</strong> {description}
                        </div>
                        <div style="padding: 15px; background: #fef2f2; border-radius: 12px; border-left: 4px solid #ef4444; color: #991b1b;">
                            <strong>Impact Analysis:</strong> {impact}
                        </div>
                    </div>
                </div>
                
                <!-- Stats Column -->
                <div>
                    <div class="section-box">
                        <div class="section-title"><span>📊</span> Activity Dashboard</div>
                        <div class="stat-grid">
                            <div class="stat-cell"><span class="num">{summary.get('processes_created', 0)}</span><span class="lab">Processes</span></div>
                            <div class="stat-cell"><span class="num">{summary.get('files_modified', 0)}</span><span class="lab">File Ops</span></div>
                            <div class="stat-cell"><span class="num">{summary.get('network_connections', 0)}</span><span class="lab">Net Conn</span></div>
                            <div class="stat-cell"><span class="num">{summary.get('dns_queries', 0)}</span><span class="lab">DNS</span></div>
                            <div class="stat-cell"><span class="num" style="color: {'#ef4444' if summary.get('persistence_attempts', 0) > 0 else '#64748b'}">{summary.get('persistence_attempts', 0)}</span><span class="lab">Persistence</span></div>
                            <div class="stat-cell"><span class="num">{summary.get('config_changes', 0)}</span><span class="lab">Config</span></div>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- Behavioral Characteristics -->
            {characteristics_html}

            <!-- AI Detailed Analysis -->
            <div class="ai-box section" style="margin-top: 30px;">
                <div class="ai-header"><span>🤖</span> SENTINEL AI ANALYSIS</div>
                <div class="ai-content">
                    {report.get('llm_analysis', {}).get('analysis', ai_explanation)}
                </div>
            </div>
            
            <!-- Indicators of Compromise -->
            {ioc_html}
            
            <!-- Event Timeline -->
            <div class="section-box">
                <div class="section-title"><span>⏱️</span> Execution Timeline</div>
                <div class="timeline-container">
                    {timeline_html}
                </div>
            </div>
            
            <!-- Recommendations -->
            <div class="section-box" style="background: #ecfdf5; border-color: #6ee7b7;">
                <div class="section-title" style="color: #065f46;"><span>💡</span> Mitigation & Recommendations</div>
                <ul style="list-style: none; padding-left: 0;">
                    {''.join(f'<li style="margin-bottom: 10px; color: #065f46; display: flex; align-items: start;"><span style="margin-right: 10px;">🛡️</span> {rec}</li>' for rec in recommendations)}
                </ul>
            </div>
        </div>
        
        <div class="footer">
            <p><strong>SentinelAI Sandbox Engine</strong> | Private Deployment</p>
            <p style="margin-top: 5px; opacity: 0.5;">Sanitized Environment v2.4.1</p>
        </div>
    </div>
</body>
</html>
"""
        return html
    
    def _generate_characteristics_html(self, matched_behaviors: List[str]) -> str:
        """Generate HTML for behavioral signature matches"""
        if not matched_behaviors:
            return ""
            
        behaviors_html = ""
        for behavior in matched_behaviors:
            behaviors_html += f'<div style="margin-bottom: 8px;">• {behavior}</div>'
            
        return f"""
        <div class="ai-box section" style="margin-top: 30px; background: #fefce8; border-color: #fef08a;">
            <div class="ai-header" style="color: #854d0e;"><span>⚖️</span> BEHAVIORAL CHARACTERISTICS</div>
            <div class="ai-content" style="color: #713f12;">
                {behaviors_html}
            </div>
        </div>
        """

    def _generate_timeline_html(self, events: List[Dict[str, Any]]) -> str:
        """Generate structured timeline items"""
        if not events:
            return '<div style="text-align: center; color: #94a3b8; padding: 20px;">No observable events recorded.</div>'
        
        html = ""
        for event in events:
            cat = event.get("category", "process")
            sev = event.get("severity", "low")
            color = self.colors.get(cat, self.colors["low"])
            
            # Format display time (HH:MM:SS)
            try:
                time_str = datetime.fromisoformat(event["timestamp"]).strftime("%H:%M:%S")
            except:
                time_str = "--:--:--"
                
            desc = ""
            details = event.get("details", {})
            if event["event_type"] == "process_created":
                desc = f"New process: <strong>{details.get('name')}</strong> (PID: {details.get('pid')})"
            elif event["event_type"] == "file_modified":
                desc = f"File modified: <code>{details.get('name')}</code>"
            elif event["event_type"] == "file_created":
                desc = f"New file created: <code>{details.get('name')}</code>"
            elif event["event_type"] == "network_connection":
                desc = f"Outbound connection: <code>{details.get('remote_address')}</code> ({details.get('protocol')})"
            elif event["event_type"] == "dns_query":
                desc = f"DNS Query: Targeted <code>{details.get('dns_server')}</code>"
            elif event["event_type"] == "persistence_attempt":
                desc = f"<strong>PERSISTENCE:</strong> Wrote to startup path <code>{details.get('name')}</code>"
            else:
                desc = f"{event['event_type'].replace('_', ' ').capitalize()}: {details.get('name', details.get('path', ''))}"
            
            html += f"""
            <div class="timeline-item">
                <div class="timeline-dot" style="background: {self.colors.get(sev, color)}"></div>
                <div class="timeline-content">
                    <div class="timeline-time">{time_str}</div>
                    <div class="timeline-type" style="color: {color}">{cat}</div>
                    <div class="timeline-desc">{desc}</div>
                </div>
            </div>
            """
        return html
    
    def _generate_ioc_section(self, report: Dict[str, Any]) -> str:
        """Generate Indicators of Compromise section"""
        net_summary = report.get("detailed_summaries", {}).get("network", {})
        events = report.get("events", [])
        
        iocs = []
        
        # IP IoCs
        for ip in net_summary.get("remote_ips", []):
            iocs.append({"label": "IP ADDRESS", "val": ip})
        
        # Domain/Hostname IoCs
        for host in net_summary.get("unique_hostnames", []):
            iocs.append({"label": "DOMAIN/HOST", "val": host})
            
        # File IoCs (only high/critical severity writes)
        for event in events:
            if event.get("category") == "file" and event.get("severity") in ["high", "critical"]:
                iocs.append({"label": "DROPPED FILE", "val": event["details"].get("name", "")})
                
        # Persistence IoCs
        for event in events:
            if event.get("category") == "persistence":
                iocs.append({"label": "AUTORUN PATH", "val": event["details"].get("path", "")})
        
        if not iocs:
            return ""
            
        ioc_items_html = "".join([f'<div class="ioc-item"><span class="ioc-label">{i["label"]}</span>{i["val"]}</div>' for i in iocs])
        
        return f"""
        <div class="section-box">
            <div class="section-title"><span>🚩</span> Indicators of Compromise (IoCs)</div>
            <div class="ioc-grid">
                {ioc_items_html}
            </div>
        </div>
        """

    def _generate_score_breakdown_html(self, threat_assessment: Dict[str, Any]) -> str:
        """Generate score breakdown horizontal bar"""
        by_cat = threat_assessment.get("by_category", {})
        total = sum(by_cat.values()) or 1
        
        segments = ""
        legend = ""
        
        for cat, val in by_cat.items():
            if val == 0: continue
            width = (val / total) * 100
            color = self.colors.get(cat, "#cbd5e1")
            segments += f'<div class="score-segment" style="width: {width}%; background: {color}"></div>'
            legend += f"""
            <div class="legend-item">
                <div class="legend-dot" style="background: {color}"></div>
                <span>{cat.replace('_', ' ').title()} ({val})</span>
            </div>
            """
            
        return f"""
        <div class="score-bar">{segments}</div>
        <div class="score-legend">{legend}</div>
        """
    
    def _format_size(self, size_bytes: int) -> str:
        """Format file size in human-readable format"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if size_bytes < 1024.0:
                return f"{size_bytes:.1f} {unit}"
            size_bytes /= 1024.0
        return f"{size_bytes:.1f} TB"
    



if __name__ == "__main__":

    # Test the HTML generator
    import sys
    
    if len(sys.argv) < 2:
        print("Usage: python html_report_generator.py <json_report_path>")
        sys.exit(1)
    
    # Load JSON report
    with open(sys.argv[1], 'r') as f:
        report = json.load(f)
    
    # Generate HTML
    generator = HTMLReportGenerator()
    output_path = sys.argv[1].replace('.json', '.html')
    generator.generate(report, output_path)
    
    print(f"✅ HTML report generated: {output_path}")

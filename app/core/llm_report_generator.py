"""
SentinelAI LLM Report Generator
Uses LLM to analyze logs and generate intelligent security reports
"""

import json
from typing import Dict, Any, List
from pathlib import Path
from datetime import datetime
import logging

logger = logging.getLogger(__name__)


class LLMReportGenerator:
    """
    Generates intelligent security reports using LLM analysis
    """
    
    def __init__(self, api_key: str = None, model: str = "gpt-4"):
        """
        Initialize LLM report generator
        
        Args:
            api_key: OpenAI API key (optional, can use env variable)
            model: LLM model to use
        """
        self.api_key = api_key
        self.model = model
        self.use_llm = api_key is not None
    
    def generate_report(
        self,
        sandbox_report: Dict[str, Any],
        suspicious_behaviors: List[Dict[str, Any]],
        log_content: str = None
    ) -> Dict[str, Any]:
        """
        Generate intelligent report using LLM analysis
        
        Args:
            sandbox_report: Original sandbox report
            suspicious_behaviors: List of detected suspicious behaviors
            log_content: Content of the behavior log file
            
        Returns:
            Enhanced report with LLM analysis
        """
        
        if self.use_llm:
            llm_analysis = self._analyze_with_llm(
                sandbox_report,
                suspicious_behaviors,
                log_content
            )
        else:
            llm_analysis = self._generate_fallback_analysis(
                sandbox_report,
                suspicious_behaviors
            )
        
        # Combine all information
        enhanced_report = {
            **sandbox_report,
            "suspicious_behaviors": {
                "total_detected": len(suspicious_behaviors),
                "behaviors": suspicious_behaviors,
                "summary": self._summarize_behaviors(suspicious_behaviors)
            },
            "llm_analysis": llm_analysis,
            "generated_at": datetime.now().isoformat()
        }
        
        return enhanced_report
    
    def _analyze_with_llm(
        self,
        sandbox_report: Dict[str, Any],
        suspicious_behaviors: List[Dict[str, Any]],
        log_content: str
    ) -> Dict[str, Any]:
        """Use LLM to analyze the data and generate insights"""
        
        try:
            import google.generativeai as genai
            genai.configure(api_key=self.api_key)
            
            # Prepare the prompt
            prompt = self._build_analysis_prompt(
                sandbox_report,
                suspicious_behaviors,
                log_content
            )
            
            # Call Gemini
            model = genai.GenerativeModel(
                self.model,
                system_instruction="You are a cybersecurity expert analyzing malware behavior. Provide clear, actionable insights."
            )
            
            generation_config = genai.types.GenerationConfig(
                temperature=0.3,
                max_output_tokens=1500,
            )
            
            response = model.generate_content(
                prompt,
                generation_config=generation_config
            )
            
            analysis_text = response.text
            
            return {
                "enabled": True,
                "model": self.model,
                "analysis": analysis_text,
                "threat_assessment": self._extract_threat_level(analysis_text),
                "key_findings": self._extract_key_findings(analysis_text),
                "recommendations": self._extract_recommendations(analysis_text)
            }
            
        except Exception as e:
            error_msg = str(e)
            if "429" in error_msg or "quota" in error_msg.lower():
                msg = "RATE LIMIT EXCEEDED: Your Gemini API quota for the day has been reached. Please check your plan at ai.google.dev or try again later."
            elif "400" in error_msg or "invalid" in error_msg.lower():
                msg = "INVALID API KEY: The Gemini API key provided is invalid. Please check your .env file."
            else:
                msg = f"LLM analysis failed: {error_msg}"
            
            logger.error(msg)
            result = self._generate_fallback_analysis(sandbox_report, suspicious_behaviors)
            result["analysis"] = f"### [ ! ] AI ANALYSIS UNAVAILABLE\n\n{msg}\n\n--- Fallback to rule-based analysis ---\n\n{result.get('analysis', '')}"
            return result
    
    def _build_analysis_prompt(
        self,
        sandbox_report: Dict[str, Any],
        suspicious_behaviors: List[Dict[str, Any]],
        log_content: str
    ) -> str:
        """Build the prompt for LLM analysis"""
        
        file_info = sandbox_report.get("file_info", {})
        summary = sandbox_report.get("summary", {})
        
        prompt = f"""Analyze this malware sandbox execution and provide a security assessment.

FILE INFORMATION:
- Name: {file_info.get('name', 'Unknown')}
- Type: {file_info.get('type', 'Unknown')}
- Size: {file_info.get('size', 0)} bytes
- Hash: {file_info.get('hash', 'Unknown')}

EXECUTION SUMMARY:
- Total Events: {summary.get('total_events', 0)}
- Processes Created: {summary.get('processes_created', 0)}
- Files Modified: {summary.get('files_modified', 0)}
- Network Connections: {summary.get('network_connections', 0)}
- Persistence Attempts: {summary.get('persistence_attempts', 0)}
- File Write Burst: {summary.get('file_write_burst', False)}

SUSPICIOUS BEHAVIORS DETECTED ({len(suspicious_behaviors)}):
"""
        
        for behavior in suspicious_behaviors:
            prompt += f"\n- [{behavior['severity'].upper()}] {behavior['name']}: {behavior['description']}"
            if behavior.get('details'):
                prompt += f"\n  Details: {json.dumps(behavior['details'], indent=2)}"
        
        if log_content:
            # Include a snippet of the raw log if it's too long
            log_snippet = log_content
            if len(log_snippet) > 8000:
                log_snippet = log_snippet[:4000] + "\n... [SNIP] ...\n" + log_snippet[-4000:]
            
            prompt += f"\n\nRAW EXECUTION LOG (STRACE PERFORMANCE): \n```\n{log_snippet}\n```"

        prompt += """

Please provide:
1. DETAILED BEHAVIORAL ANALYSIS: Explain what the malware is actually doing based on the raw logs and suspicious behaviors.
2. KEY FINDINGS: 3-5 most important observations.
3. MALWARE TYPE/CLASSIFICATION: What specific type of malware this is (e.g., Trojan, Ransomware, Spyware, etc.) and why.
4. NETWORK ACTIVITY: Identify any ports it's opening or trying to open.
5. RECOMMENDATIONS: Specific actions to take.

Be concise but thorough. Focus on actionable insights from the raw behavior."""
        
        return prompt
    
    def _generate_fallback_analysis(
        self,
        sandbox_report: Dict[str, Any],
        suspicious_behaviors: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """Generate rule-based analysis when LLM is not available"""
        
        summary = sandbox_report.get("summary", {})
        
        # Calculate threat level
        critical_count = sum(1 for b in suspicious_behaviors if b["severity"] == "critical")
        high_count = sum(1 for b in suspicious_behaviors if b["severity"] == "high")
        
        if critical_count >= 2:
            threat_level = "Critical"
        elif critical_count >= 1 or high_count >= 3:
            threat_level = "High"
        elif high_count >= 1:
            threat_level = "Medium"
        elif len(suspicious_behaviors) > 0:
            threat_level = "Low"
        else:
            threat_level = "Safe"
        
        # Generate key findings
        key_findings = []
        if summary.get("file_write_burst"):
            key_findings.append("Rapid file modification pattern detected (ransomware indicator)")
        if summary.get("network_connections", 0) > 0:
            key_findings.append(f"Established {summary['network_connections']} network connections")
        if summary.get("persistence_attempts", 0) > 0:
            key_findings.append("Attempted to establish persistence mechanisms")
        if summary.get("processes_created", 0) > 5:
            key_findings.append(f"Created {summary['processes_created']} child processes")
        
        if not key_findings:
            key_findings.append("No significant malicious activity detected")
        
        # Generate recommendations
        recommendations = []
        if threat_level in ["Critical", "High"]:
            recommendations.extend([
                "🚨 DO NOT execute this file on production systems",
                "🗑️ Delete the file immediately",
                "🛡️ Run a full system scan with updated antivirus",
                "🔐 Change passwords if the file was executed"
            ])
        elif threat_level == "Medium":
            recommendations.extend([
                "⚠️ Exercise extreme caution with this file",
                "🔍 Investigate the file source",
                "🛡️ Consider running additional scans"
            ])
        else:
            recommendations.extend([
                "✅ File appears safe based on observed behavior",
                "💡 Always verify files from trusted sources",
                "🔄 Keep antivirus definitions updated"
            ])
        
        analysis_text = f"""
THREAT ASSESSMENT: {threat_level} Risk

KEY FINDINGS:
{chr(10).join(f'• {finding}' for finding in key_findings)}

DETECTED BEHAVIORS:
{chr(10).join(f'• [{b["severity"].upper()}] {b["name"]}' for b in suspicious_behaviors[:5])}

RECOMMENDATIONS:
{chr(10).join(recommendations)}
"""
        
        return {
            "enabled": False,
            "model": "rule-based",
            "analysis": analysis_text.strip(),
            "threat_assessment": {
                "level": threat_level
            },
            "key_findings": key_findings,
            "recommendations": recommendations
        }
    
    def _extract_threat_level(self, analysis: str) -> Dict[str, Any]:
        """Extract threat level from LLM analysis"""
        # Simple extraction - could be improved with structured output
        analysis_lower = analysis.lower()
        
        if "critical" in analysis_lower:
            return {"level": "Critical"}
        elif "high" in analysis_lower:
            return {"level": "High"}
        elif "medium" in analysis_lower:
            return {"level": "Medium"}
        elif "low" in analysis_lower:
            return {"level": "Low"}
        else:
            return {"level": "Safe"}
    
    def _extract_key_findings(self, analysis: str) -> List[str]:
        """Extract key findings from LLM analysis"""
        # Look for numbered or bulleted lists
        findings = []
        lines = analysis.split('\n')
        
        in_findings = False
        for line in lines:
            if "key finding" in line.lower() or "observation" in line.lower():
                in_findings = True
                continue
            
            if in_findings and (line.strip().startswith(('-', '•', '*')) or 
                               any(line.strip().startswith(f"{i}.") for i in range(1, 10))):
                finding = line.strip().lstrip('-•*0123456789. ')
                if finding:
                    findings.append(finding)
            
            if in_findings and len(findings) >= 5:
                break
        
        return findings if findings else ["Analysis completed"]
    
    def _extract_recommendations(self, analysis: str) -> List[str]:
        """Extract recommendations from LLM analysis"""
        # Similar to key findings extraction
        recommendations = []
        lines = analysis.split('\n')
        
        in_recommendations = False
        for line in lines:
            if "recommendation" in line.lower() or "action" in line.lower():
                in_recommendations = True
                continue
            
            if in_recommendations and (line.strip().startswith(('-', '•', '*')) or 
                                      any(line.strip().startswith(f"{i}.") for i in range(1, 10))):
                rec = line.strip().lstrip('-•*0123456789. ')
                if rec:
                    recommendations.append(rec)
            
            if in_recommendations and len(recommendations) >= 5:
                break
        
        return recommendations if recommendations else ["Review the analysis above"]
    
    def _summarize_behaviors(self, behaviors: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Summarize suspicious behaviors"""
        if not behaviors:
            return {
                "message": "No suspicious behaviors detected"
            }
        
        categories = {}
        for behavior in behaviors:
            cat = behavior["category"]
            categories[cat] = categories.get(cat, 0) + 1
        
        severity_weights = {"critical": 10, "high": 5, "medium": 2, "low": 1}
        
        return {
            "message": f"{len(behaviors)} suspicious behaviors detected",
            "by_category": categories,
            "most_severe": max(behaviors, key=lambda b: severity_weights.get(b["severity"], 0))
        }


if __name__ == "__main__":
    # Test the LLM report generator
    test_report = {
        "file_info": {"name": "test.exe", "type": ".exe", "size": 1024, "hash": "abc123"},
        "summary": {
            "total_events": 10,
            "processes_created": 3,
            "files_modified": 15,
            "network_connections": 2,
            "file_write_burst": True
        }
    }
    
    test_behaviors = [
        {
            "id": 1,
            "name": "File Write Burst",
            "description": "Rapid file modifications detected",
            "severity": "critical",
            "category": "file_system",
            "details": {"files_modified": 15}
        }
    ]
    
    generator = LLMReportGenerator()  # No API key = fallback mode
    report = generator.generate_report(test_report, test_behaviors)
    
    print(json.dumps(report["llm_analysis"], indent=2))

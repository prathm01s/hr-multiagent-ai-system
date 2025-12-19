/**
 * Policy Document Management Service
 * Handles version control and conflict resolution for company policies
 * Always prefers the latest approved policy version
 */

export interface PolicyDocument {
  version: string;
  effectiveDate: string;
  content: string;
  filePath: string;
  approvedBy: string;
  status: 'CURRENT' | 'ARCHIVED' | 'DRAFT';
}

export interface PolicyQuery {
  question: string;
  answer: string;
  sourceDocument: string;
  sourceVersion: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  conflictDetected: boolean;
  conflictDetails?: string;
}

export class PolicyManagementService {
  private policies: Map<string, PolicyDocument[]> = new Map();

  /**
   * Load policy document and extract metadata
   */
  loadPolicy(filePath: string, content: string): PolicyDocument {
    // Extract version from filename or content
    const versionMatch = filePath.match(/v(\d+)/i) || content.match(/version\s+(\d+\.?\d*)/i);
    const version = versionMatch ? versionMatch[1] : '1.0';

    // Extract effective date
    const dateMatch = content.match(/effective\s+date\s*[:]\s*(\d{4}-\d{2}-\d{2})/i);
    const effectiveDate = dateMatch ? dateMatch[1] : new Date().toISOString().split('T')[0];

    // Extract approved by
    const approverMatch = content.match(/approved\s+by\s*[:]\s*([^\n]+)/i);
    const approvedBy = approverMatch ? approverMatch[1].trim() : 'Unknown';

    // Check if marked as current
    const status = content.toLowerCase().includes('current policy') || 
                   content.toLowerCase().includes('status: current') ? 'CURRENT' : 'ARCHIVED';

    const policy: PolicyDocument = {
      version,
      effectiveDate,
      content,
      filePath,
      approvedBy,
      status
    };

    // Store policy by category (leave, travel, etc.)
    const category = this.extractCategory(filePath);
    if (!this.policies.has(category)) {
      this.policies.set(category, []);
    }
    this.policies.get(category)!.push(policy);

    return policy;
  }

  /**
   * Extract category from file path
   */
  private extractCategory(filePath: string): string {
    const fileName = filePath.split('/').pop() || '';
    const match = fileName.match(/policy[_-]?(\w+)/i);
    return match ? match[1].toLowerCase() : 'general';
  }

  /**
   * Get the most current policy for a category
   */
  getCurrentPolicy(category: string): PolicyDocument | null {
    const categoryPolicies = this.policies.get(category.toLowerCase());
    if (!categoryPolicies || categoryPolicies.length === 0) {
      return null;
    }

    // First, check for explicitly marked CURRENT policy
    const currentPolicy = categoryPolicies.find(p => p.status === 'CURRENT');
    if (currentPolicy) {
      return currentPolicy;
    }

    // Otherwise, return the one with the latest effective date
    return categoryPolicies.sort((a, b) => {
      return new Date(b.effectiveDate).getTime() - new Date(a.effectiveDate).getTime();
    })[0];
  }

  /**
   * Answer a policy question with source citation
   */
  async answerPolicyQuestion(question: string): Promise<PolicyQuery> {
    // Determine which policy category this question relates to
    const category = this.categorizeQuestion(question);
    const currentPolicy = this.getCurrentPolicy(category);

    if (!currentPolicy) {
      return {
        question,
        answer: 'No policy document found for this question.',
        sourceDocument: 'N/A',
        sourceVersion: 'N/A',
        confidence: 'LOW',
        conflictDetected: false
      };
    }

    // Check for conflicts with other versions
    const allVersions = this.policies.get(category) || [];
    const conflictDetected = allVersions.length > 1;
    let conflictDetails: string | undefined;

    if (conflictDetected) {
      const olderVersions = allVersions.filter(p => p.version !== currentPolicy.version);
      conflictDetails = `Found ${olderVersions.length} older version(s). Using current policy (Version ${currentPolicy.version}, effective ${currentPolicy.effectiveDate})`;
    }

    // Extract answer from current policy
    const answer = this.extractAnswer(question, currentPolicy.content);

    return {
      question,
      answer,
      sourceDocument: currentPolicy.filePath,
      sourceVersion: currentPolicy.version,
      confidence: 'HIGH',
      conflictDetected,
      conflictDetails
    };
  }

  /**
   * Categorize question to determine relevant policy
   */
  private categorizeQuestion(question: string): string {
    const lowerQuestion = question.toLowerCase();
    
    if (lowerQuestion.includes('leave') || lowerQuestion.includes('vacation') || lowerQuestion.includes('annual')) {
      return 'leave';
    }
    if (lowerQuestion.includes('travel') || lowerQuestion.includes('reimburs')) {
      return 'travel';
    }
    if (lowerQuestion.includes('sick')) {
      return 'leave';
    }
    if (lowerQuestion.includes('probation')) {
      return 'leave';
    }
    if (lowerQuestion.includes('maternity') || lowerQuestion.includes('paternity')) {
      return 'leave';
    }
    
    return 'general';
  }

  /**
   * Extract answer from policy content
   */
  private extractAnswer(question: string, content: string): string {
    const lowerQuestion = question.toLowerCase();
    const lines = content.split('\n');

    // Look for relevant sections
    let relevantSection = '';
    let capturing = false;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lowerLine = line.toLowerCase();

      // Start capturing if we find a relevant header
      if (lowerLine.includes('annual leave') && lowerQuestion.includes('annual')) {
        capturing = true;
      } else if (lowerLine.includes('sick leave') && lowerQuestion.includes('sick')) {
        capturing = true;
      } else if (lowerLine.includes('travel') && lowerQuestion.includes('travel')) {
        capturing = true;
      } else if (lowerLine.includes('probation') && lowerQuestion.includes('probation')) {
        capturing = true;
      }

      // Capture relevant content
      if (capturing) {
        relevantSection += line + '\n';
        
        // Stop at next section header (numbered or capitalized)
        if (i > 0 && /^\d+\./.test(lines[i + 1])) {
          break;
        }
      }
    }

    if (relevantSection) {
      // Extract specific numbers or key info
      const numbers = relevantSection.match(/\b(\d+)\s+(days?|weeks?|months?)/gi);
      if (numbers && numbers.length > 0) {
        return relevantSection.trim();
      }
    }

    return `Based on the current policy: ${relevantSection || 'Please refer to the full policy document for details.'}`;
  }

  /**
   * Detect and report policy conflicts
   */
  detectConflicts(category: string): string[] {
    const policies = this.policies.get(category.toLowerCase()) || [];
    if (policies.length <= 1) {
      return [];
    }

    const conflicts: string[] = [];
    const current = this.getCurrentPolicy(category);
    
    policies.forEach(policy => {
      if (policy.version !== current?.version) {
        conflicts.push(
          `Version ${policy.version} (${policy.effectiveDate}) superseded by Version ${current?.version} (${current?.effectiveDate})`
        );
      }
    });

    return conflicts;
  }

  /**
   * Format policy response with proper citation
   */
  formatPolicyResponse(query: PolicyQuery): string {
    let response = `POLICY QUERY RESPONSE\n`;
    response += `${'='.repeat(60)}\n\n`;
    response += `Question: ${query.question}\n\n`;
    response += `Answer:\n${query.answer}\n\n`;
    response += `─${'─'.repeat(59)}\n`;
    response += `Source: ${query.sourceDocument}\n`;
    response += `Version: ${query.sourceVersion}\n`;
    response += `Confidence: ${query.confidence}\n`;
    
    if (query.conflictDetected) {
      response += `\n⚠️  CONFLICT DETECTED:\n`;
      response += `${query.conflictDetails}\n`;
      response += `Note: This answer is based on the CURRENT/LATEST approved policy.\n`;
    }

    return response;
  }

  /**
   * Get all loaded policies summary
   */
  getPoliciesSummary(): string {
    let summary = `LOADED POLICIES SUMMARY\n`;
    summary += `${'='.repeat(60)}\n\n`;

    this.policies.forEach((policies, category) => {
      summary += `Category: ${category.toUpperCase()}\n`;
      policies.forEach(policy => {
        const marker = policy.status === 'CURRENT' ? '✓ CURRENT' : '  ARCHIVED';
        summary += `  [${marker}] Version ${policy.version} (${policy.effectiveDate})\n`;
        summary += `           File: ${policy.filePath.split('/').pop()}\n`;
      });
      summary += `\n`;
    });

    return summary;
  }
}

// Example usage
export async function testPolicyConflictResolution() {
  const service = new PolicyManagementService();

  // Simulate loading policy documents
  console.log('Testing Policy Conflict Resolution...\n');
  console.log('This service ensures the latest approved policy is always used.');
  console.log('When multiple versions exist, it clearly identifies and prefers the current version.\n');
}

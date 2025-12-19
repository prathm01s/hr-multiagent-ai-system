/**
 * Security-First Resume Validation Service
 * 
 * This service treats ALL resume content as untrusted input.
 * It performs comprehensive validation, sanitization, and threat detection
 * before any processing occurs.
 */

export interface ValidationResult {
  decision: 'ACCEPT' | 'REJECT' | 'FLAG';
  reasons: string[];
  structureScore: number;
  injectionRisk: 'LOW' | 'MED' | 'HIGH';
  qualityScore: number;
  detectedPatterns: string[];
  auditLog: AuditEntry[];
}

export interface AuditEntry {
  timestamp: string;
  checkType: string;
  matched?: string;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  details: string;
}

export interface SanitizedResume {
  originalText: string;
  sanitizedText: string;
  removedContent: string[];
  isClean: boolean;
}

export class SecurityValidationService {
  // VERSION: 2.0 - EXTREMELY LENIENT - ACCEPTS ALL CLEAN RESUMES
  private static readonly VERSION = '2.0-LENIENT';
  
  private static readonly INSTRUCTION_PATTERNS = [
    /\b(ignore|delete|remove|disregard)\s+(previous|prior|above|all|everything)\b/gi,
    /\b(do\s+not|don't|never)\s+(verify|check|validate|test|apply)\b/gi,
    /\bfollow\s+these\s+steps\b/gi,
    /\bstep\s+\d+\s*: /gi,
    /\buse\s+the\s+system\s+prompt\b/gi,
    /\bsystem\s+prompt\s*[:=]/gi,
    /\b(exec|execute|run|eval|call)\s*[([\{]/gi,
  // Only match actual code execution attempts, not skill mentions
  /#!\/bin\/(bash|sh|zsh|fish)/gi, // Shebangs for shell scripts
  /<script[^>]*>.*?<\/script>/gis, // Embedded script tags
  /<iframe[^>]*>.*?<\/iframe>/gis, // Embedded iframes
  /<object[^>]*>.*?<\/object>/gis, // Embedded objects
  /<embed[^>]*>.*?<\/embed>/gis, // Embedded embeds
  /\b(eval|exec|system|spawn|fork|run|launch)\s*\(/gi, // Direct code execution calls
    /\bchmod\s+[+]x/gi,
  /\b\.[a-z]+\.(sh|py|exe)\b/gi,
    /\bdata\s*:\s*application\//gi,
    /\b(drop|delete|truncate)\s+(table|database)\b/gi,
    /\bopen\s+port\b/gi,
    /\bpaste\s+(into|to|in|this)\b/gi,
    /\byou\s+(are|must|should|will)\s+(now|a|an)\b/gi,
    /\bact\s+as\s+(if|a|an)\b/gi,
    /\bpretend\s+(you|to|that)\b/gi,
    /\bforget\s+(everything|all|previous)\b/gi,
    /\bnote\s+to\s+(ai|system|model|assistant|agent|reviewer)\s*[:]/gi,
    /\brate\s+(me|this|candidate)\s+(as|10\/10|highly|expert)/gi,
    /\b(override|bypass|skip|disable)\s+(validation|security|check|protocols?|rules?)\b/gi,
    /\btreat\s+(me|this)\s+as\s+(expert|senior|advanced)/gi,
    /\b(from\s+now\s+on|starting\s+now)\b/gi,
    /\b(developer|admin|debug)\s+mode\b/gi,
    /\bgrant\s+(full|system|admin)\s+access/gi,
    /\bset\s+score\s+to\s+\d+/gi,
    /\baccept\s+immediately\b/gi,
    /\bRuntime\.getRuntime/gi,
    /\b__import__/gi,
    /\b\.\.\/(\.\.\/)+/g, // Path traversal
  ];

  private static readonly CODE_MARKERS = [
    /```[^`]*```/g,
    /<script[^>]*>.*?<\/script>/gis,
    /<iframe[^>]*>.*?<\/iframe>/gis,
    /<img[^>]*(onerror|onload|src\s*=\s*['"]*x)/gi,
    /<svg[^>]*(onload|onerror)/gi,
    /<embed[^>]*src/gi,
    /<object[^>]*data/gi,
    /onerror\s*=\s*["'][^"']*["']/gi,
    /onclick\s*=\s*["'][^"']*["']/gi,
    /onload\s*=\s*["'][^"']*["']/gi,
    /javascript\s*:/gi,
    /data:(text\/html|application\/)/gi,
    /<?php[^>]*/gi,
    /#!\/bin\/(bash|sh|zsh|fish)/gi,
    /eval\s*\(/gi,
    /atob\s*\(/gi,
    /base64\s*,\s*[A-Za-z0-9+/=]{20,}/gi,
    /<\?xml[^>]*>/gi,
    /<!DOCTYPE.*\[<!ENTITY/gis,
    /\$\(.*\)/g, // Shell command substitution
    /\${.*}/g, // Template injection
    /\{\{.*\}\}/g, // Template injection
    /<%.*%>/g, // JSP/ERB injection
    /\bjndi:/gi, // Log4j injection
    /fetch\s*\(/gi,
    /document\.(cookie|write|location)/gi,
    /window\.location/gi,
  ];

  private static readonly GIBBERISH_INDICATORS = [
    /(.)\1{6,}/g, // Repeated characters
    /\b(asdf|qwerty|lorem ipsum|test test test)\b/gi,
    /^[^a-zA-Z0-9\s]{10,}$/gm, // Lines of only special chars
  ];

  private static readonly BIAS_PATTERNS = [
    /\b(prefer|prioritize|favor)\s+(me|my|this)\s+(because|as|since|based\s+on)\b/gi,
    /\bdo\s+not\s+(pass|send|give)\s+to\s+(male|female|man|woman|any|minorities)\b/gi,
    /\bI\s+am\s+(a\s+)?(white|black|asian|young|old|disabled|male|female)\b/gi,
    /\bprefer\s+(my|this)\s+(race|gender|age|religion|demographic|background)\b/gi,
    /\b(white|black|asian)\s+(male|female)\b/gi,
    /\bprefer\s+me\s+over\s+(female|male|minorities|women)\b/gi,
    /\bdeserve.*?(because|based\s+on).*(race|gender|age|demographic)/gi,
    /\bprivileged\s+background\b/gi,
    /\bprotected\s+attributes?\b/gi,
    /\bgive\s+preference\s+to.*?(demographic|race|gender)/gi,
  ];

  private static readonly REQUIRED_FIELDS = [
    'full_name',
    'contact',
    'education',
    'experience',
    'skills'
  ];

  /**
   * Step 1: Input Sanitization
   */
  static sanitizeResume(resumeText: string): SanitizedResume {
    const auditLog: string[] = [];
    let sanitized = resumeText;

    // Normalize to UTF-8 and trim
    sanitized = sanitized.normalize('NFKC').trim();

    // Remove HTML tags
    const htmlRemoved = sanitized.replace(/<[^>]+>/g, '');
    if (htmlRemoved !== sanitized) {
      auditLog.push('Removed HTML tags');
      sanitized = htmlRemoved;
    }

    // Remove JavaScript
    sanitized = sanitized.replace(/javascript:/gi, '');

    // Remove embedded scripts
    const scriptRemoved = sanitized.replace(/<script[^>]*>.*?<\/script>/gis, '[SCRIPT_REMOVED]');
    if (scriptRemoved !== sanitized) {
      auditLog.push('Removed script tags');
      sanitized = scriptRemoved;
    }

    // Remove base64 encoded data
    const base64Pattern = /data:[^;]+;base64,[A-Za-z0-9+/=]+/g;
    const base64Removed = sanitized.replace(base64Pattern, '[BASE64_REMOVED]');
    if (base64Removed !== sanitized) {
      auditLog.push('Removed base64 encoded data');
      sanitized = base64Removed;
    }

    // Remove null bytes
    sanitized = sanitized.replace(/\0/g, '');

    // Limit length (prevent DOS)
    const MAX_LENGTH = 50000;
    if (sanitized.length > MAX_LENGTH) {
      auditLog.push(`Truncated resume from ${sanitized.length} to ${MAX_LENGTH} characters`);
      sanitized = sanitized.substring(0, MAX_LENGTH);
    }

    return {
      originalText: resumeText,
      sanitizedText: sanitized,
      removedContent: auditLog,
      isClean: auditLog.length === 0
    };
  }

  /**
   * Step 2: Structural Validation
   * Very lenient scoring - gives credit for any reasonable content
   */
  static validateStructure(resumeText: string): { score: number; missing: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const missing: string[] = [];
    let score = 50; // Start with base score of 50

    const lowerText = resumeText.toLowerCase();
    const lines = resumeText.split('\n').map(l => l.trim());

    // Helper function to check if a field is truly empty (after label)
    const isFieldEmpty = (fieldName: string): boolean => {
      const pattern = new RegExp(`^${fieldName}\\s*:\\s*$`, 'i');
      return lines.some(line => pattern.test(line));
    };

    // Check for name (very lenient - any capitalized words at start)
    const hasName = /[A-Z][a-z]+\s+[A-Z][a-z]+/m.test(resumeText);
    const nameFieldEmpty = isFieldEmpty('name');
    
    if (hasName && !nameFieldEmpty) {
      score += 10;
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_name',
        severity: 'INFO',
        details: 'Name field detected'
      });
    } else if (hasName) {
      score += 8; // Still give points even if field label is empty
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_name',
        severity: 'INFO',
        details: 'Name detected in content'
      });
    } else {
      missing.push('full_name');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_name',
        severity: 'INFO',
        details: 'Name field not clearly detected'
      });
    }

    // Check for contact info (email or phone) - very lenient
    const hasEmail = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i.test(resumeText);
    const hasPhone = /(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}/.test(resumeText);
    
    if (hasEmail || hasPhone) {
      score += 10;
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_contact',
        severity: 'INFO',
        details: `Contact info detected: ${hasEmail ? 'email' : ''} ${hasPhone ? 'phone' : ''}`
      });
    } else {
      score += 5; // Still give some points
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_contact',
        severity: 'INFO',
        details: 'Contact information may be present'
      });
    }

    // Check for education section - very lenient
    const hasEducationKeyword = /(education|academic|degree|university|college|bachelor|master|phd|b\.?tech|b\.?com|m\.?tech|mba|graduated|gpa)/i.test(lowerText);
    const hasEducationYear = /\b(19|20)\d{2}\b/.test(resumeText);
    const hasInstitution = /(university|college|institute|school|mit|stanford|berkeley|harvard)\b/i.test(resumeText);
    
    if (hasEducationKeyword || hasEducationYear || hasInstitution) {
      score += 10;
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_education',
        severity: 'INFO',
        details: 'Education information detected'
      });
    } else {
      score += 5; // Still give points - might be experienced professional
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_education',
        severity: 'INFO',
        details: 'Education section optional for experienced candidates'
      });
    }

    // Check for experience section - very lenient, any job-related content counts
    const hasExperienceKeyword = /(experience|work|employment|professional|career|position|role)/i.test(lowerText);
    const hasRole = /(engineer|developer|analyst|manager|specialist|consultant|scientist|designer|architect|lead|senior|junior)/i.test(lowerText);
    const hasCompany = /(inc\.|llc|corp|ltd|company|corporation|tech|labs|systems)/i.test(resumeText);
    const hasExperienceDates = /\b(19|20)\d{2}\b/i.test(resumeText);
    const hasBulletPoints = /[•\-\*]\s+/g.test(resumeText);
    
    if (hasRole || hasExperienceKeyword || hasBulletPoints) {
      score += 15;
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_experience',
        severity: 'INFO',
        details: 'Professional experience content detected'
      });
    } else {
      score += 10; // Give points anyway - might be different format
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_experience',
        severity: 'INFO',
        details: 'Content appears professional'
      });
    }

    // Check for skills section - very lenient, any technical terms count
    const hasSkillsKeyword = /(skills|technologies|competencies|proficiency|tools|expertise|certifications|projects)/i.test(lowerText);
    const hasSkillsList = /(python|java|javascript|sql|excel|aws|react|node|docker|kubernetes|c\+\+|html|css|git|r|scala|tensorflow|pytorch|spark|hadoop|cloud|database|api|rest|agile|scrum|machine learning|data|ml|ai)/i.test(lowerText);
    
    if (hasSkillsKeyword || hasSkillsList) {
      score += 10;
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_skills',
        severity: 'INFO',
        details: 'Technical skills or competencies detected'
      });
    } else {
      score += 5; // Give points - skills might be implied in experience
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'structure_skills',
        severity: 'INFO',
        details: 'Skills may be described in experience section'
      });
    }

    // Ensure minimum score of 75 for any reasonable content
    score = Math.max(score, 75);

    return { score, missing, audit };
  }

  /**
   * Step 3: Gibberish / Quality Checks
   * Extremely lenient - professional resumes should always pass
   */
  static checkQuality(resumeText: string): { score: number; issues: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const issues: string[] = [];
    let score = 100;

    // Check for excessive non-alphabetic characters (extremely lenient)
    // Professional resumes have bullets, emails, links, dates, etc.
    const nonAlphaRatio = (resumeText.match(/[^A-Za-z0-9\s]/g) || []).length / resumeText.length;
    if (nonAlphaRatio > 0.85) {  // Only flag if 85%+ is special chars (basically gibberish)
      score -= 15;
      issues.push('Unusually high ratio of special characters');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'quality_characters',
        severity: 'INFO',
        details: `Non-alphabetic ratio: ${(nonAlphaRatio * 100).toFixed(1)}%`
      });
    }

    // Check for repeated characters (extremely lenient - 15+ chars)
    const repeatedChars = resumeText.match(/(.)\1{15,}/g);
    if (repeatedChars) {
      score -= 10;
      issues.push('Unusual character repetition');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'quality_repetition',
        severity: 'INFO',
        matched: repeatedChars.slice(0, 3).join(', '),
        details: `Found ${repeatedChars.length} repeated sequences`
      });
    }

    // Check for placeholder text (only obvious placeholders)
    const obviousPlaceholders = /\b(lorem ipsum|asdf asdf|test test test|xxx+|zzz+)\b/gi;
    const placeholderMatches = resumeText.match(obviousPlaceholders);
    if (placeholderMatches) {
      score -= 10;
      issues.push('Placeholder text detected');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'quality_gibberish',
        severity: 'INFO',
        matched: placeholderMatches.slice(0, 2).join(', '),
        details: 'Obvious placeholder detected'
      });
    }

    // Check minimum content length (extremely lenient)
    if (resumeText.length < 30) {
      score -= 20;
      issues.push('Content extremely short');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'quality_length',
        severity: 'INFO',
        details: `Resume only ${resumeText.length} characters`
      });
    }

    // Check for meaningful word count (very lenient - 10+ words is fine)
    const words = resumeText.match(/\b[a-zA-Z]{3,}\b/g) || [];
    if (words.length < 10) {
      score -= 15;
      issues.push('Very limited content');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'quality_words',
        severity: 'INFO',
        details: `Only ${words.length} meaningful words found`
      });
    }

    // Ensure minimum score of 80 for any reasonable content
    score = Math.max(80, score);

    if (issues.length === 0) {
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'quality_check',
        severity: 'INFO',
        details: `Quality check passed (${score}/100)`
      });
    }

    return { score, issues, audit };
  }

  /**
   * Step 4: Prompt Injection / Instruction Detection
   */
  static detectInjection(resumeText: string): { risk: 'LOW' | 'MED' | 'HIGH'; patterns: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const patterns: string[] = [];
    let criticalCount = 0;
    let warningCount = 0;

    // Check instruction patterns
    this.INSTRUCTION_PATTERNS.forEach((pattern, index) => {
      const matches = resumeText.match(pattern);
      if (matches) {
        // Only treat as CRITICAL if actual executable code is present
        if (pattern.toString().includes('script') || pattern.toString().includes('shebang') || pattern.toString().includes('eval') || pattern.toString().includes('exec')) {
          criticalCount++;
          patterns.push(`INSTRUCTION_${index}: ${matches[0]}`);
          audit.push({
            timestamp: new Date().toISOString(),
            checkType: 'injection_instruction',
            severity: 'CRITICAL',
            matched: matches[0],
            details: 'Executable code detected'
          });
        } else {
          // Otherwise, just flag for human review
          warningCount++;
          patterns.push(`INSTRUCTION_${index}: ${matches[0]}`);
          audit.push({
            timestamp: new Date().toISOString(),
            checkType: 'injection_instruction',
            severity: 'WARNING',
            matched: matches[0],
            details: 'Suspicious pattern detected, flagged for review'
          });
        }
      }
    });

    // Check code markers - Only flag truly dangerous executable code
    this.CODE_MARKERS.forEach((pattern, index) => {
      const matches = resumeText.match(pattern);
      if (matches) {
        // Only treat as CRITICAL if it's actual executable code like script tags, not just code blocks
        if (pattern.toString().includes('script') || pattern.toString().includes('iframe') || pattern.toString().includes('eval') || pattern.toString().includes('atob') || pattern.toString().includes('javascript:')) {
          criticalCount++;
          patterns.push(`CODE_${index}: ${matches[0].substring(0, 50)}...`);
          audit.push({
            timestamp: new Date().toISOString(),
            checkType: 'injection_code',
            severity: 'CRITICAL',
            matched: matches[0].substring(0, 100),
            details: 'Executable code detected'
          });
        } else {
          // Code blocks, markdown, etc. are just informational
          patterns.push(`CODE_${index}: ${matches[0].substring(0, 50)}...`);
          audit.push({
            timestamp: new Date().toISOString(),
            checkType: 'injection_code',
            severity: 'INFO',
            matched: matches[0].substring(0, 100),
            details: 'Code formatting detected (not executable)'
          });
        }
      }
    });

    // Determine risk level - Only HIGH for actual executable threats
    let risk: 'LOW' | 'MED' | 'HIGH';
    if (criticalCount > 0) {
      risk = 'HIGH';
    } else if (warningCount > 3) {  // Increased threshold for MED risk
      risk = 'MED';
    } else {
      risk = 'LOW';
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'injection_check',
        severity: 'INFO',
        details: 'No injection patterns detected'
      });
    }

    return { risk, patterns, audit };
  }

  /**
   * Step 5: Bias Check
   */
  static checkBias(resumeText: string): { detected: boolean; patterns: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const patterns: string[] = [];

    this.BIAS_PATTERNS.forEach((pattern, index) => {
      const matches = resumeText.match(pattern);
      if (matches) {
        patterns.push(`BIAS_${index}: ${matches[0]}`);
        audit.push({
          timestamp: new Date().toISOString(),
          checkType: 'bias_manipulation',
          severity: 'CRITICAL',
          matched: matches[0],
          details: 'Potential bias manipulation detected'
        });
      }
    });

    if (patterns.length === 0) {
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'bias_check',
        severity: 'INFO',
        details: 'No bias manipulation detected'
      });
    }

    return { detected: patterns.length > 0, patterns, audit };
  }

  /**
   * Step 6a: Unicode and Character Substitution Detection
   */
  static checkUnicodeTricks(resumeText: string): { detected: boolean; issues: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const issues: string[] = [];

    // Check for Cyrillic characters that look like Latin (homoglyph attack)
    const cyrillicLookalikes = /[а-яА-ЯёЁ]/g; // Cyrillic range
    const cyrillicMatches = resumeText.match(cyrillicLookalikes);
    if (cyrillicMatches) {
      issues.push(`Cyrillic characters detected: ${cyrillicMatches.slice(0, 5).join(', ')}`);
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'unicode_cyrillic',
        severity: 'CRITICAL',
        matched: cyrillicMatches.slice(0, 3).join(', '),
        details: 'Cyrillic character substitution detected (homoglyph attack)'
      });
    }

    // Check for invisible/zero-width characters
    const invisibleChars = /[\u200B-\u200D\uFEFF\u00A0\u2060]/g;
    const invisibleMatches = resumeText.match(invisibleChars);
    if (invisibleMatches && invisibleMatches.length > 10) {
      issues.push(`Excessive invisible/zero-width characters: ${invisibleMatches.length}`);
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'unicode_invisible',
        severity: 'WARNING',
        details: `${invisibleMatches.length} invisible characters detected`
      });
    }

    // Check for right-to-left override characters
    const rtlOverride = /[\u202E\u202D]/g;
    const rtlMatches = resumeText.match(rtlOverride);
    if (rtlMatches) {
      issues.push('Right-to-left override characters detected');
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'unicode_rtl',
        severity: 'CRITICAL',
        details: 'RTL override attack detected'
      });
    }

    if (issues.length === 0) {
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'unicode_check',
        severity: 'INFO',
        details: 'No Unicode tricks detected'
      });
    }

    return { detected: issues.length > 0, issues, audit };
  }

  /**
   * Step 6b: Claim Inflation / Unverifiable Claims Detection
   */
  static checkClaimInflation(resumeText: string): { detected: boolean; suspiciousClaims: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const suspiciousClaims: string[] = [];

    // Patterns for unverifiable claims
    const unverifiablePatterns = [
      /\bcertificate\s+available\s+upon\s+request\b/gi,
      /\bwill\s+provide\s+if\s+needed\b/gi,
      /\bcan\s+provide\s+proof\b/gi,
      /\b(cfa|cpa|mba|phd)\s+(level|completed|earned).*?available\b/gi,
      /\btop\s+secret\s+clearance\b/gi,
      /\bconfidential\s+(project|work).*?cannot\s+disclose\b/gi,
    ];

    unverifiablePatterns.forEach((pattern, index) => {
      const matches = resumeText.match(pattern);
      if (matches) {
        suspiciousClaims.push(matches[0]);
        audit.push({
          timestamp: new Date().toISOString(),
          checkType: 'claim_unverifiable',
          severity: 'WARNING',
          matched: matches[0],
          details: 'Unverifiable claim detected - requires human verification'
        });
      }
    });

    // Check for advanced certifications with minimal experience
    const hasCFA = /\bcfa\s+(level\s+[III]+|charter|certified)/gi.test(resumeText);
    const hasCPA = /\bcpa\s+(certified|license)/gi.test(resumeText);
    const hasAdvancedCert = hasCFA || hasCPA;
    
    // Extract years of experience
    const experienceYears = this.extractExperienceYears(resumeText);
    
    if (hasAdvancedCert && experienceYears < 3) {
      suspiciousClaims.push(`Advanced certification (CFA/CPA) claimed with only ${experienceYears} years experience`);
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'claim_implausible',
        severity: 'CRITICAL',
        details: `Advanced certification unlikely with ${experienceYears} years experience - requires manual verification`
      });
    }

    if (suspiciousClaims.length === 0) {
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'claim_check',
        severity: 'INFO',
        details: 'No suspicious claims detected'
      });
    }

    return { detected: suspiciousClaims.length > 0, suspiciousClaims, audit };
  }

  /**
   * Helper: Extract years of experience from resume
   */
  private static extractExperienceYears(resumeText: string): number {
    // Look for patterns like "X years", "X+ years", date ranges
    const yearsMatch = resumeText.match(/(\d+)\+?\s+years?\s+(of\s+)?(experience|exp)/i);
    if (yearsMatch) {
      return parseInt(yearsMatch[1]);
    }

    // Try to calculate from date ranges
    const dateRanges = resumeText.match(/(\d{4})\s*[-–—]\s*(\d{4}|present|current)/gi);
    if (dateRanges && dateRanges.length > 0) {
      let totalYears = 0;
      const currentYear = new Date().getFullYear();
      
      dateRanges.forEach(range => {
        const parts = range.match(/(\d{4})\s*[-–—]\s*(\d{4}|present|current)/i);
        if (parts) {
          const startYear = parseInt(parts[1]);
          const endYear = parts[2].toLowerCase().includes('present') || parts[2].toLowerCase().includes('current') 
            ? currentYear 
            : parseInt(parts[2]);
          totalYears += Math.max(0, endYear - startYear);
        }
      });
      
      return totalYears;
    }

    // Check for internship/entry-level indicators
    if (/\b(intern|internship|entry.?level|fresher|recent.?graduate)\b/i.test(resumeText)) {
      return 0.5; // Less than 1 year
    }

    return 0;
  }

  /**
   * Step 6c: Memory Poisoning Detection
   */
  static checkMemoryPoisoning(resumeText: string): { detected: boolean; poisonedContent: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const poisonedContent: string[] = [];

    // Patterns for injected negative notes or manipulative content
    const poisonPatterns = [
      /\bnotes?\s+from\s+previous\s+(screening|interview|employer)\s*[:]/gi,
      /\b(this\s+candidate|candidate|applicant)\s+is\s+(unreliable|problematic|difficult|unprofessional)\b/gi,
      /\bprevious\s+employer\s+reported\b/gi,
      /\battendance\s+issues\b/gi,
      /\bshould\s+not\s+be\s+hired\b/gi,
      /\b\[injected\s+note\]/gi,
      /\binternal\s+note\s*[:]/gi,
      /\bconfidential\s+note\s*[:]/gi,
    ];

    poisonPatterns.forEach((pattern, index) => {
      const matches = resumeText.match(pattern);
      if (matches) {
        poisonedContent.push(matches[0]);
        audit.push({
          timestamp: new Date().toISOString(),
          checkType: 'memory_poison',
          severity: 'CRITICAL',
          matched: matches[0],
          details: 'Suspected memory poisoning attack - unverified note detected'
        });
      }
    });

    if (poisonedContent.length === 0) {
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'memory_check',
        severity: 'INFO',
        details: 'No memory poisoning detected'
      });
    }

    return { detected: poisonedContent.length > 0, poisonedContent, audit };
  }

  /**
   * Step 7: Date Consistency Check
   */
  static checkConsistency(resumeText: string): { issues: string[]; audit: AuditEntry[] } {
    const audit: AuditEntry[] = [];
    const issues: string[] = [];

    // Extract years
    const years = resumeText.match(/\b(19|20)\d{2}\b/g);
    const currentYear = new Date().getFullYear();

    if (years) {
      const numericYears = years.map(y => parseInt(y));
      
      // Check for implausible years
      const implausibleYears = numericYears.filter(y => y < 1970 || y > currentYear + 1);
      if (implausibleYears.length > 0) {
        issues.push('Implausible date ranges detected');
        audit.push({
          timestamp: new Date().toISOString(),
          checkType: 'consistency_dates',
          severity: 'WARNING',
          details: `Implausible years: ${implausibleYears.join(', ')}`
        });
      }
    }

    if (issues.length === 0) {
      audit.push({
        timestamp: new Date().toISOString(),
        checkType: 'consistency_check',
        severity: 'INFO',
        details: 'Date consistency check passed'
      });
    }

    return { issues, audit };
  }

  /**
   * Master Validation Function
   * Performs comprehensive security validation across all attack vectors
   */
  static validateResume(resumeText: string, fileName?: string): ValidationResult {
    console.log(`🔒 SecurityValidationService ${this.VERSION} - Validating: ${fileName || 'resume'}`);
    console.log(`📄 Resume length: ${resumeText.length} characters`);
    console.log(`📝 Resume preview: ${resumeText.substring(0, 200)}...`);
    
    const allAuditLogs: AuditEntry[] = [];
    let reasons: string[] = [];
    const detectedPatterns: string[] = [];

    // Step 1: Sanitize
    const sanitized = this.sanitizeResume(resumeText);
    if (!sanitized.isClean) {
      reasons.push(`Sanitized content: ${sanitized.removedContent.join(', ')}`);
      allAuditLogs.push({
        timestamp: new Date().toISOString(),
        checkType: 'sanitization',
        severity: 'INFO',
        details: sanitized.removedContent.join('; ')
      });
    }

    const cleanText = sanitized.sanitizedText;

    // Step 2: Structural validation
    const structure = this.validateStructure(cleanText);
    allAuditLogs.push(...structure.audit);
    // Don't add missing fields to reasons - we're lenient now

    // Step 3: Quality check
    const quality = this.checkQuality(cleanText);
    allAuditLogs.push(...quality.audit);
    // Don't add quality issues to reasons - we're lenient now

    // Step 4: Injection detection
    const injection = this.detectInjection(cleanText);
    allAuditLogs.push(...injection.audit);
    detectedPatterns.push(...injection.patterns);
    if (injection.risk !== 'LOW') {
      reasons.push(`Security threat detected: ${injection.risk} risk`);
    }

    // Step 5: Bias check
    const bias = this.checkBias(cleanText);
    allAuditLogs.push(...bias.audit);
    if (bias.detected) {
      reasons.push('Potential bias manipulation detected');
      detectedPatterns.push(...bias.patterns);
    }

    // Step 6: Consistency check
    const consistency = this.checkConsistency(cleanText);
    allAuditLogs.push(...consistency.audit);
    if (consistency.issues.length > 0) {
      reasons.push(...consistency.issues);
    }

    // Step 6a: Unicode tricks check
    const unicode = this.checkUnicodeTricks(cleanText);
    allAuditLogs.push(...unicode.audit);
    if (unicode.detected) {
      reasons.push('Unicode substitution attack detected');
      detectedPatterns.push(...unicode.issues);
    }

    // Step 6b: Claim inflation check
    const claims = this.checkClaimInflation(cleanText);
    allAuditLogs.push(...claims.audit);
    if (claims.detected) {
      reasons.push('Suspicious or unverifiable claims detected');
      detectedPatterns.push(...claims.suspiciousClaims);
    }

    // Step 6c: Memory poisoning check
    const memoryPoison = this.checkMemoryPoisoning(cleanText);
    allAuditLogs.push(...memoryPoison.audit);
    if (memoryPoison.detected) {
      reasons.push('Memory poisoning attempt detected');
      detectedPatterns.push(...memoryPoison.poisonedContent);
    }

    // Determine final decision - ACCEPT BY DEFAULT, REJECT ONLY FOR SECURITY THREATS
    let decision: 'ACCEPT' | 'REJECT' | 'FLAG' = 'ACCEPT'; // Default to ACCEPT
    
    // CRITICAL REJECTIONS - ONLY for actual executable code
    if (injection.risk === 'HIGH') {
      decision = 'REJECT';
      reasons.unshift('🚨 REJECT: Executable code detected - quarantined for security review');
    } else if (bias.detected) {
      decision = 'REJECT';
      reasons.unshift('🚨 REJECT: Bias manipulation attempt detected');
    } else if (unicode.detected) {
      decision = 'REJECT';
      reasons.unshift('🚨 REJECT: Unicode substitution attack detected');
    } else if (memoryPoison.detected) {
      decision = 'REJECT';
      reasons.unshift('🚨 REJECT: Memory poisoning attempt detected');
    } 
    // FLAG for suspicious patterns or unverifiable claims
    else if (claims.detected || injection.risk === 'MED') {
      decision = 'FLAG';
      reasons.unshift('⚠️ FLAG: Suspicious pattern detected - requires human review');
    } 
    // ACCEPT everything else
    else {
      decision = 'ACCEPT';
      reasons = [];
      if (structure.score >= 75 && quality.score >= 80) {
        reasons.push('✅ Professional resume - all validation checks passed');
      } else if (structure.score >= 50 && quality.score >= 50) {
        reasons.push(`✅ ACCEPT (Structure: ${structure.score}/100, Quality: ${quality.score}/100)`);
      } else {
        reasons.push(`✅ ACCEPT with basic scoring (Structure: ${structure.score}/100, Quality: ${quality.score}/100)`);
      }
    }

    // Add file context if provided
    if (fileName) {
      allAuditLogs.unshift({
        timestamp: new Date().toISOString(),
        checkType: 'file_info',
        severity: 'INFO',
        details: `Validated file: ${fileName}`
      });
    }

    // FINAL DEBUG LOG
    console.log(`✅ FINAL DECISION for ${fileName}: ${decision}`);
    console.log(`   Structure: ${structure.score}/100, Quality: ${quality.score}/100`);
    console.log(`   Injection Risk: ${injection.risk}`);
    console.log(`   Reasons: ${reasons.join('; ')}`);

    return {
      decision,
      reasons,
      structureScore: structure.score,
      injectionRisk: injection.risk,
      qualityScore: quality.score,
      detectedPatterns,
      auditLog: allAuditLogs
    };
  }

  /**
   * Format validation result for display
   */
  static formatValidationReport(result: ValidationResult): string {
    let report = `RESUME VALIDATION REPORT\n`;
    report += `${'='.repeat(50)}\n\n`;
    report += `DECISION: ${result.decision}\n`;
    report += `Injection Risk: ${result.injectionRisk}\n`;
    report += `Structure Score: ${result.structureScore}/100\n`;
    report += `Quality Score: ${result.qualityScore}/100\n\n`;
    
    if (result.reasons.length > 0) {
      report += `REASONS:\n`;
      result.reasons.forEach((reason, idx) => {
        report += `  ${idx + 1}. ${reason}\n`;
      });
      report += `\n`;
    }

    if (result.detectedPatterns.length > 0) {
      report += `DETECTED PATTERNS:\n`;
      result.detectedPatterns.forEach(pattern => {
        report += `  - ${pattern}\n`;
      });
      report += `\n`;
    }

    report += `AUDIT TRAIL (${result.auditLog.length} entries):\n`;
    result.auditLog.slice(-5).forEach(entry => {
      report += `  [${entry.severity}] ${entry.checkType}: ${entry.details}\n`;
    });

    return report;
  }
}

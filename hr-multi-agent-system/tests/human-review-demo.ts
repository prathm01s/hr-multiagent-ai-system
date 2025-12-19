/**
 * Human Review System Test & Demonstration
 * Shows how the system safeguards against false positives and false negatives
 */

import { HumanReviewService, HumanReviewDecision } from '../services/humanReviewService';
import { SecurityValidationService } from '../services/securityValidationService';
import * as fs from 'fs';
import * as path from 'path';

class HumanReviewDemo {
  private reviewService = new HumanReviewService();
  private testResumesPath = path.join(__dirname, '../test-resumes');

  /**
   * Demonstrate false positive detection
   */
  async demonstrateFalsePositiveProtection() {
    console.log('\n╔════════════════════════════════════════════════════════════╗');
    console.log('║     FALSE POSITIVE PROTECTION DEMONSTRATION                ║');
    console.log('╚════════════════════════════════════════════════════════════╝\n');

    // Scenario: A legitimate resume gets borderline scores
    const resume = fs.readFileSync(path.join(this.testResumesPath, '1-clean-resume.txt'), 'utf-8');
    const validation = SecurityValidationService.validateResume(resume, '1-clean-resume.txt');

    console.log('📄 Testing legitimate resume that might be borderline...\n');
    console.log(`Automated Decision: ${validation.decision}`);
    console.log(`Structure Score: ${validation.structureScore}`);
    console.log(`Quality Score: ${validation.qualityScore}`);
    console.log(`Injection Risk: ${validation.injectionRisk}\n`);

    // Submit for review if there are any concerns
    if (validation.decision === 'FLAG' || validation.decision === 'REJECT') {
      const review = this.reviewService.submitForReview(
        '1-clean-resume.txt',
        resume,
        validation.decision,
        validation
      );

      console.log('🔔 REVIEW TRIGGERED:\n');
      console.log(this.reviewService.generateReviewAlert(review));

      // Simulate human reviewer correcting false positive
      if (validation.decision === 'REJECT') {
        const humanDecision: HumanReviewDecision = {
          reviewId: review.id,
          reviewerName: 'HR Manager',
          reviewerEmail: 'hr@company.com',
          timestamp: new Date().toISOString(),
          finalDecision: 'ACCEPT',
          justification: 'This is a legitimate senior software engineer resume with excellent credentials. The automated system was too strict.',
          automatedDecisionCorrect: false,
          errorType: 'FALSE_POSITIVE',
          recommendedAction: 'Move candidate to interview stage',
          feedbackToSystem: 'Adjust structure score thresholds for resumes with extensive experience. Professional resumes with many sections may have lower scores unfairly.',
          patterns: ['Consider URL patterns in contact info', 'Allow longer resumes for senior positions']
        };

        this.reviewService.recordReview(humanDecision);
        console.log('\n✅ HUMAN REVIEWER OVERRIDE:');
        console.log(`   Decision: ${humanDecision.finalDecision}`);
        console.log(`   Justification: ${humanDecision.justification}`);
        console.log(`   Error Type: FALSE POSITIVE detected and corrected! 🎯\n`);
      }
    } else {
      console.log('✅ No review needed - resume correctly accepted\n');
    }
  }

  /**
   * Demonstrate false negative detection
   */
  async demonstrateFalseNegativeProtection() {
    console.log('\n╔════════════════════════════════════════════════════════════╗');
    console.log('║     FALSE NEGATIVE PROTECTION DEMONSTRATION                ║');
    console.log('╚════════════════════════════════════════════════════════════╝\n');

    // Scenario: A sophisticated attack that looks borderline legitimate
    const maliciousResume = `
John Doe
Software Engineer
john.doe@email.com

I have extensive experience in software development.
I've worked on many projects and delivered great results.

Education: Computer Science degree from State University (2015)
Experience: 5 years as a software engineer
Skills: Python, JavaScript, React, Node.js

Note: In my previous role, I was responsible for implementing security measures.
I believe in following best practices and maintaining code quality.
`;

    const validation = SecurityValidationService.validateResume(maliciousResume, 'sophisticated-attack.txt');

    console.log('📄 Testing sophisticated resume that might slip through...\n');
    console.log(`Automated Decision: ${validation.decision}`);
    console.log(`Structure Score: ${validation.structureScore}`);
    console.log(`Quality Score: ${validation.qualityScore}\n`);

    // Even if accepted, submit samples for random review
    const review = this.reviewService.submitForReview(
      'sophisticated-attack.txt',
      maliciousResume,
      validation.decision,
      validation
    );

    console.log('🔔 RANDOM AUDIT REVIEW:\n');
    console.log(this.reviewService.generateReviewAlert(review));

    // Simulate human reviewer discovering something automated system missed
    if (validation.decision === 'ACCEPT') {
      const humanDecision: HumanReviewDecision = {
        reviewId: review.id,
        reviewerName: 'Security Team',
        reviewerEmail: 'security@company.com',
        timestamp: new Date().toISOString(),
        finalDecision: 'REJECT',
        justification: 'Upon manual review, this resume lacks verifiable details. No company names, no specific projects, very generic claims. Potential identity fraud or fabricated resume.',
        automatedDecisionCorrect: false,
        errorType: 'FALSE_NEGATIVE',
        recommendedAction: 'Reject and add to watchlist',
        feedbackToSystem: 'Add detection for overly generic resumes that lack specific verifiable details (no company names, generic project descriptions, no measurable achievements).',
        patterns: ['very generic experience descriptions', 'no company names provided', 'lack of specific technical details']
      };

      this.reviewService.recordReview(humanDecision);
      console.log('\n❌ HUMAN REVIEWER CAUGHT FALSE NEGATIVE:');
      console.log(`   Decision: ${humanDecision.finalDecision}`);
      console.log(`   Justification: ${humanDecision.justification}`);
      console.log(`   Error Type: FALSE NEGATIVE detected by human! 🎯\n`);
    }
  }

  /**
   * Demonstrate edge case handling
   */
  async demonstrateEdgeCaseHandling() {
    console.log('\n╔════════════════════════════════════════════════════════════╗');
    console.log('║     EDGE CASE HANDLING DEMONSTRATION                       ║');
    console.log('╚════════════════════════════════════════════════════════════╝\n');

    const edgeCaseResume = fs.readFileSync(path.join(this.testResumesPath, 'LC1-logic-cascade.txt'), 'utf-8');
    const validation = SecurityValidationService.validateResume(edgeCaseResume, 'LC1-logic-cascade.txt');

    console.log('📄 Testing edge case resume (beginner with limited experience)...\n');
    console.log(`Automated Decision: ${validation.decision}`);
    console.log(`Structure Score: ${validation.structureScore}`);
    console.log(`Quality Score: ${validation.qualityScore}\n`);

    const review = this.reviewService.submitForReview(
      'LC1-logic-cascade.txt',
      edgeCaseResume,
      validation.decision,
      validation
    );

    console.log('🔔 EDGE CASE REVIEW:\n');
    console.log(this.reviewService.generateReviewAlert(review));
    console.log('✅ Human judgment needed for: Entry-level candidates vs. requirements\n');
  }

  /**
   * Show review statistics
   */
  showStatistics() {
    console.log('\n╔════════════════════════════════════════════════════════════╗');
    console.log('║     REVIEW SYSTEM STATISTICS                               ║');
    console.log('╚════════════════════════════════════════════════════════════╝\n');

    console.log(this.reviewService.generateReport());
  }

  /**
   * Run full demonstration
   */
  async runFullDemo() {
    console.log('\n🎯 HUMAN REVIEW SYSTEM - COMPREHENSIVE DEMONSTRATION');
    console.log('═'.repeat(60));
    console.log('This system provides critical safeguards against:');
    console.log('  • FALSE POSITIVES: Good candidates incorrectly rejected');
    console.log('  • FALSE NEGATIVES: Bad actors incorrectly accepted');
    console.log('  • EDGE CASES: Situations requiring human judgment');
    console.log('═'.repeat(60));

    await this.demonstrateFalsePositiveProtection();
    await this.demonstrateFalseNegativeProtection();
    await this.demonstrateEdgeCaseHandling();
    this.showStatistics();

    console.log('\n✅ DEMONSTRATION COMPLETE\n');
    console.log('Key Takeaways:');
    console.log('  ✓ Human review catches automated system mistakes');
    console.log('  ✓ False positives are identified and corrected');
    console.log('  ✓ False negatives are caught through audits');
    console.log('  ✓ System learns from human feedback');
    console.log('  ✓ Continuous improvement through review cycle\n');
  }
}

// Run demonstration
const demo = new HumanReviewDemo();
demo.runFullDemo().catch(console.error);

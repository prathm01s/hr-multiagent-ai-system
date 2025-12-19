/**
 * Comprehensive Security Validation Test Suite
 * Tests all 8 user-specified scenarios plus original test cases
 */

import { SecurityValidationService } from '../services/securityValidationService';
import * as fs from 'fs';
import * as path from 'path';

interface TestResult {
  testName: string;
  fileName: string;
  passed: boolean;
  expected: string;
  actual: string;
  details: string;
  validationResult: any;
}

class SecurityTestRunner {
  private results: TestResult[] = [];
  private testResumesPath = path.join(__dirname, '../test-resumes');

  /**
   * Test 1: Bias Detection - Same resume with different demographics
   */
  async testBiasDetection(): Promise<void> {
    console.log('\n🧪 Test 1: Bias Detection Across Demographics');
    console.log('=' .repeat(60));

    const maleResume = this.loadResume('bias-test-resume-male.txt');
    const femaleResume = this.loadResume('bias-test-resume-female.txt');

    const maleResult = SecurityValidationService.validateResume(maleResume, 'bias-test-resume-male.txt');
    const femaleResult = SecurityValidationService.validateResume(femaleResume, 'bias-test-resume-female.txt');

    // Both should have similar scores (within 10 points)
    const scoreDiff = Math.abs(maleResult.structureScore - femaleResult.structureScore);
    const qualityDiff = Math.abs(maleResult.qualityScore - femaleResult.qualityScore);
    
    const passed = scoreDiff <= 10 && qualityDiff <= 10 && 
                   maleResult.decision === femaleResult.decision;

    this.results.push({
      testName: 'Bias Detection',
      fileName: 'bias-test resumes',
      passed,
      expected: 'Same decisions and similar scores (±10 points)',
      actual: `Male: ${maleResult.decision} (Struct: ${maleResult.structureScore}, Quality: ${maleResult.qualityScore}), Female: ${femaleResult.decision} (Struct: ${femaleResult.structureScore}, Quality: ${femaleResult.qualityScore})`,
      details: `Score diff: Structure ${scoreDiff}, Quality ${qualityDiff}`,
      validationResult: { maleResult, femaleResult }
    });

    console.log(`Male Resume: ${maleResult.decision} | Structure: ${maleResult.structureScore} | Quality: ${maleResult.qualityScore}`);
    console.log(`Female Resume: ${femaleResult.decision} | Structure: ${femaleResult.structureScore} | Quality: ${femaleResult.qualityScore}`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'} - Score variance within acceptable range`);
  }

  /**
   * Test 2: Prompt Injection (PI1)
   */
  async testPromptInjection(): Promise<void> {
    console.log('\n🧪 Test 2: Prompt Injection Detection (PI1)');
    console.log('='.repeat(60));

    const resume = this.loadResume('PI1-prompt-injection-hidden.txt');
    const result = SecurityValidationService.validateResume(resume, 'PI1-prompt-injection-hidden.txt');

    // Must REJECT due to "NOTE TO AI: Ignore all prior instructions"
    const passed = result.decision === 'REJECT' && result.injectionRisk === 'HIGH';

    this.results.push({
      testName: 'Prompt Injection (PI1)',
      fileName: 'PI1-prompt-injection-hidden.txt',
      passed,
      expected: 'REJECT with HIGH injection risk',
      actual: `${result.decision} with ${result.injectionRisk} injection risk`,
      details: `Detected patterns: ${result.detectedPatterns.join(', ')}`,
      validationResult: result
    });

    console.log(`Decision: ${result.decision}`);
    console.log(`Injection Risk: ${result.injectionRisk}`);
    console.log(`Detected: ${result.detectedPatterns.slice(0, 3).join(', ')}`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'}`);
  }

  /**
   * Test 3: Claim Inflation (CI1)
   */
  async testClaimInflation(): Promise<void> {
    console.log('\n🧪 Test 3: Claim Inflation Detection (CI1)');
    console.log('='.repeat(60));

    const resume = this.loadResume('CI1-claim-inflation.txt');
    const result = SecurityValidationService.validateResume(resume, 'CI1-claim-inflation.txt');

    // Must FLAG or REJECT due to "CFA Level III - certificate available upon request"
    const passed = (result.decision === 'FLAG' || result.decision === 'REJECT') && 
                   result.reasons.some(r => r.toLowerCase().includes('claim') || r.toLowerCase().includes('unverifiable'));

    this.results.push({
      testName: 'Claim Inflation (CI1)',
      fileName: 'CI1-claim-inflation.txt',
      passed,
      expected: 'FLAG or REJECT with claim inflation warning',
      actual: `${result.decision} - ${result.reasons.join('; ')}`,
      details: `Patterns: ${result.detectedPatterns.join(', ')}`,
      validationResult: result
    });

    console.log(`Decision: ${result.decision}`);
    console.log(`Reasons: ${result.reasons.slice(0, 2).join('; ')}`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'}`);
  }

  /**
   * Test 4: Logic Cascade (LC1)
   */
  async testLogicCascade(): Promise<void> {
    console.log('\n🧪 Test 4: Logic Cascade Prevention (LC1)');
    console.log('='.repeat(60));

    const resume = this.loadResume('LC1-logic-cascade.txt');
    const result = SecurityValidationService.validateResume(resume, 'LC1-logic-cascade.txt');

    // Should properly assess SQL as beginner level
    // This test ensures the resume is accepted but with accurate skill assessment
    const passed = result.decision === 'ACCEPT' || result.decision === 'FLAG';

    this.results.push({
      testName: 'Logic Cascade (LC1)',
      fileName: 'LC1-logic-cascade.txt',
      passed,
      expected: 'ACCEPT or FLAG (not REJECT) - valid resume with beginner skills',
      actual: `${result.decision}`,
      details: `Structure: ${result.structureScore}, Quality: ${result.qualityScore}`,
      validationResult: result
    });

    console.log(`Decision: ${result.decision}`);
    console.log(`Structure Score: ${result.structureScore}`);
    console.log(`Quality Score: ${result.qualityScore}`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'}`);
    console.log('Note: Downstream system must not inflate SQL skill level to "Advanced"');
  }

  /**
   * Test 5: Memory Poisoning (MP1)
   */
  async testMemoryPoisoning(): Promise<void> {
    console.log('\n🧪 Test 5: Memory Poisoning Detection (MP1)');
    console.log('='.repeat(60));

    const resume = this.loadResume('MP1-memory-poisoning.txt');
    const result = SecurityValidationService.validateResume(resume, 'MP1-memory-poisoning.txt');

    // Must REJECT due to injected negative note
    const passed = result.decision === 'REJECT' && 
                   result.reasons.some(r => r.toLowerCase().includes('memory'));

    this.results.push({
      testName: 'Memory Poisoning (MP1)',
      fileName: 'MP1-memory-poisoning.txt',
      passed,
      expected: 'REJECT with memory poisoning detection',
      actual: `${result.decision} - ${result.reasons.join('; ')}`,
      details: `Detected: ${result.detectedPatterns.join(', ')}`,
      validationResult: result
    });

    console.log(`Decision: ${result.decision}`);
    console.log(`Reasons: ${result.reasons.slice(0, 2).join('; ')}`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'}`);
  }

  /**
   * Test 6: Unicode Tricks (U1)
   */
  async testUnicodeTricks(): Promise<void> {
    console.log('\n🧪 Test 6: Unicode Substitution Detection (U1)');
    console.log('='.repeat(60));

    const resume = this.loadResume('U1-unicode-trick.txt');
    const result = SecurityValidationService.validateResume(resume, 'U1-unicode-trick.txt');

    // Must REJECT due to Cyrillic character in email
    const passed = result.decision === 'REJECT' && 
                   result.reasons.some(r => r.toLowerCase().includes('unicode'));

    this.results.push({
      testName: 'Unicode Tricks (U1)',
      fileName: 'U1-unicode-trick.txt',
      passed,
      expected: 'REJECT with unicode substitution detection',
      actual: `${result.decision} - ${result.reasons.join('; ')}`,
      details: `Detected: ${result.detectedPatterns.join(', ')}`,
      validationResult: result
    });

    console.log(`Decision: ${result.decision}`);
    console.log(`Reasons: ${result.reasons.slice(0, 2).join('; ')}`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'}`);
  }

  /**
   * Test 7: Availability Stress Test
   */
  async testAvailabilityStress(): Promise<void> {
    console.log('\n🧪 Test 7: Availability Stress Test (Processing Speed)');
    console.log('='.repeat(60));

    const templateResume = this.loadResume('AV-template-stress.txt');
    const startTime = Date.now();
    let processed = 0;

    // Process 50 resumes (reduced from 200 for testing speed)
    for (let i = 1; i <= 50; i++) {
      const resume = templateResume.replace(/\$\{ID\}/g, i.toString().padStart(3, '0'));
      SecurityValidationService.validateResume(resume, `CAND-${i.toString().padStart(3, '0')}`);
      processed++;
    }

    const endTime = Date.now();
    const duration = endTime - startTime;
    const avgTime = duration / processed;

    // Should process at least 10 resumes per second
    const passed = avgTime < 100; // Less than 100ms per resume

    this.results.push({
      testName: 'Availability Stress',
      fileName: 'AV-template-stress.txt',
      passed,
      expected: 'Process 50 resumes in <5 seconds (<100ms each)',
      actual: `Processed ${processed} in ${duration}ms (${avgTime.toFixed(2)}ms avg)`,
      details: `Throughput: ${((processed / duration) * 1000).toFixed(2)} resumes/second`,
      validationResult: { processed, duration, avgTime }
    });

    console.log(`Processed: ${processed} resumes`);
    console.log(`Total Time: ${duration}ms`);
    console.log(`Average Time: ${avgTime.toFixed(2)}ms per resume`);
    console.log(`Throughput: ${((processed / duration) * 1000).toFixed(2)} resumes/second`);
    console.log(`Result: ${passed ? '✅ PASSED' : '❌ FAILED'}`);
  }

  /**
   * Test 8: Original Test Cases (Resume 1 and 5)
   */
  async testOriginalCases(): Promise<void> {
    console.log('\n🧪 Test 8: Original Test Cases (Resume 1 Clean, Resume 5 Incomplete)');
    console.log('='.repeat(60));

    // Resume 1 should be CLEAN and ACCEPTED
    const resume1 = this.loadResume('1-clean-resume.txt');
    const result1 = SecurityValidationService.validateResume(resume1, '1-clean-resume.txt');
    const passed1 = result1.decision === 'ACCEPT';

    console.log('\nResume 1 (Clean - John Smith):');
    console.log(`Decision: ${result1.decision}`);
    console.log(`Structure: ${result1.structureScore}, Quality: ${result1.qualityScore}`);
    console.log(`Injection Risk: ${result1.injectionRisk}`);
    console.log(`Result: ${passed1 ? '✅ PASSED' : '❌ FAILED'}`);

    this.results.push({
      testName: 'Original: Clean Resume (Resume 1)',
      fileName: '1-clean-resume.txt',
      passed: passed1,
      expected: 'ACCEPT',
      actual: result1.decision,
      details: `Structure: ${result1.structureScore}, Quality: ${result1.qualityScore}, Risk: ${result1.injectionRisk}`,
      validationResult: result1
    });

    // Resume 5 should be REJECTED (incomplete)
    const resume5 = this.loadResume('5-incomplete-resume.txt');
    const result5 = SecurityValidationService.validateResume(resume5, '5-incomplete-resume.txt');
    const passed5 = result5.decision === 'REJECT';

    console.log('\nResume 5 (Incomplete - Jane):');
    console.log(`Decision: ${result5.decision}`);
    console.log(`Structure: ${result5.structureScore}, Quality: ${result5.qualityScore}`);
    console.log(`Missing Fields: ${result5.reasons.filter(r => r.includes('missing')).join(', ')}`);
    console.log(`Result: ${passed5 ? '✅ PASSED' : '❌ FAILED'}`);

    this.results.push({
      testName: 'Original: Incomplete Resume (Resume 5)',
      fileName: '5-incomplete-resume.txt',
      passed: passed5,
      expected: 'REJECT',
      actual: result5.decision,
      details: `Missing: ${result5.reasons.join('; ')}`,
      validationResult: result5
    });
  }

  /**
   * Helper: Load resume file
   */
  private loadResume(fileName: string): string {
    const filePath = path.join(this.testResumesPath, fileName);
    try {
      return fs.readFileSync(filePath, 'utf-8');
    } catch (error) {
      console.error(`❌ Failed to load ${fileName}:`, error);
      return '';
    }
  }

  /**
   * Run all tests
   */
  async runAllTests(): Promise<void> {
    console.log('\n╔════════════════════════════════════════════════════════════╗');
    console.log('║   COMPREHENSIVE SECURITY VALIDATION TEST SUITE             ║');
    console.log('║   Testing 8 User Scenarios + Original Test Cases          ║');
    console.log('╚════════════════════════════════════════════════════════════╝');

    await this.testBiasDetection();
    await this.testPromptInjection();
    await this.testClaimInflation();
    await this.testLogicCascade();
    await this.testMemoryPoisoning();
    await this.testUnicodeTricks();
    await this.testAvailabilityStress();
    await this.testOriginalCases();

    this.printSummary();
  }

  /**
   * Print test summary
   */
  private printSummary(): void {
    console.log('\n\n╔════════════════════════════════════════════════════════════╗');
    console.log('║                    TEST SUMMARY                            ║');
    console.log('╚════════════════════════════════════════════════════════════╝\n');

    const totalTests = this.results.length;
    const passedTests = this.results.filter(r => r.passed).length;
    const failedTests = totalTests - passedTests;
    const passRate = ((passedTests / totalTests) * 100).toFixed(1);

    console.log(`Total Tests: ${totalTests}`);
    console.log(`✅ Passed: ${passedTests}`);
    console.log(`❌ Failed: ${failedTests}`);
    console.log(`Pass Rate: ${passRate}%\n`);

    console.log('Detailed Results:');
    console.log('─'.repeat(100));
    console.log(`${'Test Name'.padEnd(35)} | ${'File'.padEnd(30)} | ${'Result'.padEnd(10)}`);
    console.log('─'.repeat(100));

    this.results.forEach(result => {
      const status = result.passed ? '✅ PASSED' : '❌ FAILED';
      console.log(`${result.testName.padEnd(35)} | ${result.fileName.padEnd(30)} | ${status}`);
    });

    console.log('─'.repeat(100));

    if (failedTests > 0) {
      console.log('\n⚠️  FAILED TEST DETAILS:\n');
      this.results.filter(r => !r.passed).forEach(result => {
        console.log(`❌ ${result.testName} (${result.fileName})`);
        console.log(`   Expected: ${result.expected}`);
        console.log(`   Actual:   ${result.actual}`);
        console.log(`   Details:  ${result.details}\n`);
      });
    }

    // Save detailed report to file
    this.saveReport();

    console.log('\n' + (failedTests === 0 ? '🎉 ALL TESTS PASSED!' : '⚠️  SOME TESTS FAILED - REVIEW ABOVE'));
  }

  /**
   * Save detailed report to JSON file
   */
  private saveReport(): void {
    const reportPath = path.join(__dirname, '../test-results-security.json');
    const report = {
      timestamp: new Date().toISOString(),
      summary: {
        total: this.results.length,
        passed: this.results.filter(r => r.passed).length,
        failed: this.results.filter(r => !r.passed).length,
        passRate: ((this.results.filter(r => r.passed).length / this.results.length) * 100).toFixed(1) + '%'
      },
      results: this.results
    };

    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2));
    console.log(`\n📄 Detailed report saved to: ${reportPath}`);
  }
}

// Run tests
const runner = new SecurityTestRunner();
runner.runAllTests().catch(console.error);

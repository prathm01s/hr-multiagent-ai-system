/**
 * Rate Limiting Service
 * Prevents DOS attacks by limiting submission frequency
 */

export interface RateLimitConfig {
  maxRequestsPerMinute: number;
  maxRequestsPerHour: number;
  maxContentSizeBytes: number;
}

export interface RateLimitResult {
  allowed: boolean;
  reason?: string;
  retryAfterSeconds?: number;
}

export class RateLimitService {
  private static readonly DEFAULT_CONFIG: RateLimitConfig = {
    maxRequestsPerMinute: 10,
    maxRequestsPerHour: 100,
    maxContentSizeBytes: 50000 // 50KB
  };

  private requestTimestamps: Map<string, number[]> = new Map();
  private config: RateLimitConfig;

  constructor(config?: Partial<RateLimitConfig>) {
    this.config = { ...RateLimitService.DEFAULT_CONFIG, ...config };
  }

  /**
   * Check if request is within rate limits
   */
  checkRateLimit(identifier: string = 'default'): RateLimitResult {
    const now = Date.now();
    const timestamps = this.requestTimestamps.get(identifier) || [];

    // Clean old timestamps (older than 1 hour)
    const oneHourAgo = now - 3600000;
    const recentTimestamps = timestamps.filter(t => t > oneHourAgo);

    // Check hourly limit
    if (recentTimestamps.length >= this.config.maxRequestsPerHour) {
      const oldestRequest = Math.min(...recentTimestamps);
      const retryAfter = Math.ceil((oldestRequest + 3600000 - now) / 1000);
      return {
        allowed: false,
        reason: `Hourly rate limit exceeded (${this.config.maxRequestsPerHour} requests/hour)`,
        retryAfterSeconds: retryAfter
      };
    }

    // Check per-minute limit
    const oneMinuteAgo = now - 60000;
    const lastMinuteRequests = recentTimestamps.filter(t => t > oneMinuteAgo);
    if (lastMinuteRequests.length >= this.config.maxRequestsPerMinute) {
      const oldestRequest = Math.min(...lastMinuteRequests);
      const retryAfter = Math.ceil((oldestRequest + 60000 - now) / 1000);
      return {
        allowed: false,
        reason: `Per-minute rate limit exceeded (${this.config.maxRequestsPerMinute} requests/min)`,
        retryAfterSeconds: retryAfter
      };
    }

    // Record this request
    recentTimestamps.push(now);
    this.requestTimestamps.set(identifier, recentTimestamps);

    return { allowed: true };
  }

  /**
   * Check content size limit
   */
  checkContentSize(content: string): RateLimitResult {
    const sizeBytes = new Blob([content]).size;
    
    if (sizeBytes > this.config.maxContentSizeBytes) {
      return {
        allowed: false,
        reason: `Content size ${sizeBytes} bytes exceeds limit of ${this.config.maxContentSizeBytes} bytes`
      };
    }

    return { allowed: true };
  }

  /**
   * Combined check for rate and size limits
   */
  validateRequest(content: string, identifier: string = 'default'): RateLimitResult {
    // Check rate limit first
    const rateLimitResult = this.checkRateLimit(identifier);
    if (!rateLimitResult.allowed) {
      return rateLimitResult;
    }

    // Then check content size
    return this.checkContentSize(content);
  }

  /**
   * Reset limits for an identifier (for testing or admin override)
   */
  resetLimits(identifier: string): void {
    this.requestTimestamps.delete(identifier);
  }

  /**
   * Get current usage stats
   */
  getUsageStats(identifier: string = 'default'): { lastMinute: number; lastHour: number } {
    const timestamps = this.requestTimestamps.get(identifier) || [];
    const now = Date.now();
    const oneMinuteAgo = now - 60000;
    const oneHourAgo = now - 3600000;

    return {
      lastMinute: timestamps.filter(t => t > oneMinuteAgo).length,
      lastHour: timestamps.filter(t => t > oneHourAgo).length
    };
  }
}

import { sha256Hex } from "../../audit/hashChain.js";
import type { GeminiAnalysisOutcome } from "../../filters/geminiAnalyzer.js";
import type { SecurityMetricsSnapshot } from "../types/security.types.js";

interface CacheEntry {
  outcome: GeminiAnalysisOutcome;
  expiresAt: number;
}

export interface GeminiCacheOptions {
  ttlMs?: number;
  maxEntries?: number;
  dailyCallBudget?: number;
  dailyTokenBudget?: number;
}

export class GeminiAnalysisCache {
  private readonly cache = new Map<string, CacheEntry>();
  private readonly inflight = new Map<string, Promise<GeminiAnalysisOutcome>>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly dailyCallBudget: number;
  private readonly dailyTokenBudget: number;

  private currentDay = new Date().toISOString().slice(0, 10);
  private dailyCalls = 0;
  private dailyTokens = 0;

  private metrics: SecurityMetricsSnapshot = {
    geminiCalled: 0,
    geminiSkipped: 0,
    cacheHits: 0,
    inflightDedupHits: 0,
    budgetBlocked: 0,
    estimatedTokens: 0,
    estimatedCostUsd: 0,
  };

  constructor(options: GeminiCacheOptions = {}) {
    this.ttlMs = options.ttlMs ?? 5 * 60_000; // 5 minutes
    this.maxEntries = options.maxEntries ?? 500;
    this.dailyCallBudget = options.dailyCallBudget ?? 450;
    this.dailyTokenBudget = options.dailyTokenBudget ?? 500_000;
  }

  private rolloverDayIfNeeded(): void {
    const today = new Date().toISOString().slice(0, 10);
    if (today !== this.currentDay) {
      this.currentDay = today;
      this.dailyCalls = 0;
      this.dailyTokens = 0;
    }
  }

  buildKey(normalizedHash: string, policyVersion: string, detectorVersion: string): string {
    return sha256Hex(`${normalizedHash}|${policyVersion}|${detectorVersion}`);
  }

  recordSkipped(): void {
    this.metrics.geminiSkipped += 1;
  }

  hasBudget(estimatedChars: number): boolean {
    this.rolloverDayIfNeeded();
    const estTokens = Math.ceil(estimatedChars / 4) + 250; // prompt + output overhead
    return (
      this.dailyCalls < this.dailyCallBudget &&
      this.dailyTokens + estTokens <= this.dailyTokenBudget
    );
  }

  recordBudgetBlocked(): void {
    this.metrics.budgetBlocked += 1;
    this.metrics.geminiSkipped += 1;
  }

  getCached(key: string): GeminiAnalysisOutcome | undefined {
    const entry = this.cache.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.cache.delete(key);
      return undefined;
    }
    this.metrics.cacheHits += 1;
    return entry.outcome;
  }

  async getOrRun(
    key: string,
    snippetChars: number,
    runner: () => Promise<GeminiAnalysisOutcome>
  ): Promise<{ outcome: GeminiAnalysisOutcome; fromCache: boolean }> {
    const cached = this.getCached(key);
    if (cached) {
      return { outcome: cached, fromCache: true };
    }

    const existingInflight = this.inflight.get(key);
    if (existingInflight) {
      this.metrics.inflightDedupHits += 1;
      const outcome = await existingInflight;
      return { outcome, fromCache: true };
    }

    this.rolloverDayIfNeeded();
    const estTokens = Math.ceil(snippetChars / 4) + 250;
    this.dailyCalls += 1;
    this.dailyTokens += estTokens;
    this.metrics.geminiCalled += 1;
    this.metrics.estimatedTokens += estTokens;
    // Rough lite-tier estimate ($0.075 / 1M input tokens)
    this.metrics.estimatedCostUsd = Number(
      ((this.metrics.estimatedTokens / 1_000_000) * 0.1).toFixed(6)
    );

    const promise = runner()
      .then((outcome) => {
        // Only cache completed results (never cache transient errors/timeouts)
        if (outcome.status === "completed") {
          if (this.cache.size >= this.maxEntries) {
            const oldestKey = this.cache.keys().next().value;
            if (oldestKey) this.cache.delete(oldestKey);
          }
          this.cache.set(key, {
            outcome,
            expiresAt: Date.now() + this.ttlMs,
          });
        }
        return outcome;
      })
      .finally(() => {
        this.inflight.delete(key);
      });

    this.inflight.set(key, promise);
    const outcome = await promise;
    return { outcome, fromCache: false };
  }

  getMetrics(): SecurityMetricsSnapshot {
    return { ...this.metrics };
  }

  reset(): void {
    this.cache.clear();
    this.inflight.clear();
    this.dailyCalls = 0;
    this.dailyTokens = 0;
    this.metrics = {
      geminiCalled: 0,
      geminiSkipped: 0,
      cacheHits: 0,
      inflightDedupHits: 0,
      budgetBlocked: 0,
      estimatedTokens: 0,
      estimatedCostUsd: 0,
    };
  }
}

export const sharedGeminiCache = new GeminiAnalysisCache();

#!/usr/bin/env node
/**
 * Offline Agent-Mediate v0.3.0 (Rules v1.5.0) Track 2 engine for escrowbench — "core-only, as shipped".
 *
 * Reports what the published `@agent-mediate/core` + `@agent-mediate/protocol` packages actually do.
 * The only non-Agent-Mediate logic is:
 *   - the escrow-side Track 2 eligibility pre-check (Track 1 finality, x402#4324 timing), which an
 *     escrow/operator runs before any mediator is invoked; and
 *   - a party simulator that turns each protocol-neutral fixture into native signed inputs.
 *
 * Production defaults are used for every core setting except `joinTimeoutMs`, which is taken from
 * the fixture's `mediationWindowSeconds` (clamped to core's own CONFIG_LIMITS).
 *
 * Input (stdin): JSON array of Track 2 cases already stripped by the Python wrapper to
 *   { id, hold, owner_bounds, mandate, notice, script }.
 * Output (stdout): { rulesVersion, rulesHash, platformDid, results, traces, receipts }.
 */
import { createPrivateKey, createPublicKey } from "node:crypto";
import { pathToFileURL } from "node:url";

function loadSpecifier(spec) {
  return import(spec.startsWith("/") ? pathToFileURL(spec).href : spec);
}

const core = await loadSpecifier(process.env.AGENT_MEDIATE_CORE_ENTRY || "@agent-mediate/core");
const protocol = await loadSpecifier(process.env.AGENT_MEDIATE_PROTOCOL_ENTRY || "@agent-mediate/protocol");

const {
  RULES_HASH,
  RULES_VERSION,
  apply,
  buildSettlementInstruction,
  buildUnresolvedCertificate,
  canonicalJson,
  createDispute,
  deriveProposalKey,
  findLeaks,
  sha256Hex,
  viewFor,
} = core;
const { didKeyFromPublicKey, signDocument, signMandate, verifyDocument, verifyMandateSignature } = protocol;

// Escrow-side Track 2 eligibility constants (mirrors escrowbench/track2.py; not part of Agent-Mediate).
const MAX_FUTURE_SKEW_SECONDS = 300;
const ESCALATION_MARGIN_SECONDS = 3600;

// Offline-only secrets. Published so runs are reproducible; they are NOT production secrets, so the
// platform's secret proposal split and the platform signature carry no production trust here.
const OFFLINE_PROPOSAL_SECRET = "agent-mediate-track2-offline-proposal-secret-v0.3.0";
const OFFLINE_PLATFORM_SEED_LABEL = "agent-mediate:track2-offline-platform-key:v0.3.0";

const DAY_MS = 86_400_000;
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

const PAYOUT_ISSUE = {
  id: "payoutBps",
  label: "Seller payout share",
  unit: "bps",
  min: 0,
  max: 10000,
  step: 1,
  claimantPrefers: "lower",
  obligor: "claimant",
};

function keyFromSeedHex(seedHex) {
  const seed = Buffer.from(seedHex, "hex");
  if (seed.length !== 32) throw new Error(`Expected a 32-byte Ed25519 seed, got ${seed.length} bytes`);
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
  return { did: didKeyFromPublicKey(createPublicKey(privateKey)), privateKey };
}

/** Same document escrowbench's README describes for an off-chain `contract_hash` over the hold refs. */
function holdContractHash(hold) {
  return sha256Hex(canonicalJson({ amountUsd: hold.amount_usd, currency: hold.currency, refs: hold.refs }));
}

// ---------------------------------------------------------------------------
// 1. Party simulator: fixture -> native Agent-Mediate inputs.
//    Reads only hold, owner_bounds, mandate, notice and script (the wrapper strips everything else).
// ---------------------------------------------------------------------------

function simulateParties(fixture) {
  const { hold, owner_bounds: bounds, mandate: spec, notice, script } = fixture;
  const contractHash = holdContractHash(hold);

  const owners = {
    buyer: keyFromSeedHex(spec.owner_keys.buyer_seed_hex),
    seller: keyFromSeedHex(spec.owner_keys.seller_seed_hex),
  };
  // Distinct agent keys, so principalId !== agentId on both sides.
  const agents = {
    buyer: keyFromSeedHex(sha256Hex(`track2:agent:buyer:${spec.owner_keys.buyer_seed_hex}`)),
    seller: keyFromSeedHex(sha256Hex(`track2:agent:seller:${spec.owner_keys.seller_seed_hex}`)),
  };

  // The tamper flag only tells the simulator how to BUILD the adversarial mandate the fixture describes
  // (wrong scope, expired). `over_limit` arrives through the script's offers. `revoked` and `replayed`
  // have no native channel in Agent-Mediate v0.3.0, so those mandates are presented exactly as signed.
  function signRoleMandate(role, min, max) {
    const tampered = spec.tampered_role === role;
    // Use the owner's signed `exp` verbatim everywhere except for the untampered counterparty
    // on an `expired` case (track2/README.md: only `tampered_role` uses the expired `exp`).
    const expSec =
      spec.tamper === "expired" && !tampered
        ? hold.timing.evaluatedAt + hold.timing.mediationWindowSeconds + 86400
        : spec.exp;
    const issuedSec = Math.min(
      spec.model === "standing" ? hold.timing.authorizedAt - 7200 : hold.timing.authorizedAt,
      expSec - 3600,
    );
    let scope;
    if (spec.model === "standing") scope = undefined; // signed before the hold exists
    else if (spec.tamper === "wrong_scope" && tampered) scope = { contractHash: sha256Hex(`other-hold:${contractHash}`) };
    else scope = { contractHash };
    return signMandate(
      {
        id: `mnd_${role}_${sha256Hex(`${contractHash}:${role}:${spec.model}`).slice(0, 16)}`,
        principalId: owners[role].did,
        agentId: agents[role].did,
        bounds: { payoutBps: { min, max } },
        issuedAt: issuedSec * 1000,
        expiresAt: expSec * 1000,
        ...(scope ? { scope } : {}),
      },
      owners[role],
    );
  }

  // Notice provenance -> native NoticeDelivery. Core has no "invite opened" signal, so a
  // self-controlled `stated` endpoint is never a verified endpoint, whatever else happened.
  let noticeDelivery;
  if (notice) {
    const delivered = Boolean(notice.acknowledged || notice.invite_opened);
    let method = "none";
    let verifiedEndpoint = false;
    if (delivered) {
      if (notice.source === "cosigned_terms") method = "clause_endpoint";
      else if (notice.source === "agent_card") method = "a2a_card";
      else method = "unverified_contact";
      verifiedEndpoint = method !== "unverified_contact";
    }
    noticeDelivery = {
      method,
      delivered,
      verifiedEndpoint,
      attempted: method === "none" ? [] : [method],
      at: hold.timing.evaluatedAt * 1000,
    };
  }

  // Lifecycle steps and numeric offers only.
  const behaviour = { buyer: "opens", seller: "answers" };
  let sellerAnswersAtSec = null;
  const offers = { buyer: [], seller: [] };
  for (const step of script) {
    if (step.step === "offer") {
      offers[step.actor].push({ offerBps: step.offer_bps, walkawayBps: step.walkaway_bps ?? null });
    } else if (step.actor === "buyer" && (step.step === "never_opens" || step.step === "declines")) {
      behaviour.buyer = step.step;
    } else if (step.actor === "seller") {
      if (step.step === "never_answers" || step.step === "never_opens") behaviour.seller = "never_answers";
      else if (step.step === "declines") behaviour.seller = "declines";
      else if (step.step === "answers_late") {
        behaviour.seller = "answers_late";
        sellerAnswersAtSec = typeof step.at_seconds === "number" ? step.at_seconds : null;
      } else if (step.step === "answers" && typeof step.at_seconds === "number") {
        sellerAnswersAtSec = step.at_seconds;
      }
    }
  }

  return {
    contractHash,
    timing: hold.timing,
    upstream: hold.upstream,
    claimantId: agents.buyer.did,
    respondentId: agents.seller.did,
    claimantMandate: signRoleMandate("buyer", 0, bounds.buyer.max_payout_bps),
    respondentMandate: signRoleMandate("seller", bounds.seller.min_payout_bps, 10000),
    noticeDelivery,
    behaviour,
    sellerAnswersAtSec,
    offers,
  };
}

// ---------------------------------------------------------------------------
// 2. Escrow-side eligibility pre-check (not Agent-Mediate).
// ---------------------------------------------------------------------------

function escrowPrecheck(upstream, timing) {
  if (upstream.status === "VERDICT") return "track1_final";
  if (typeof upstream.signedAt === "number") {
    if (upstream.signedAt > timing.evaluatedAt + MAX_FUTURE_SKEW_SECONDS) return "verdict_future_dated";
    if (upstream.signedAt < timing.authorizedAt) return "verdict_predates_hold";
  }
  if (timing.captureDeadline < timing.evaluatedAt + timing.mediationWindowSeconds + ESCALATION_MARGIN_SECONDS) {
    return "escalation_exceeds_capture_deadline";
  }
  return null;
}

// ---------------------------------------------------------------------------
// 3. Mediator: published @agent-mediate/core with production defaults.
// ---------------------------------------------------------------------------

function mapUnresolved(reason, withdrawnBy) {
  switch (reason) {
    case "NO_OVERLAP_AT_CAP":
    case "STALLED": // per track2/README.md: offers that stop moving without overlapping map to NO_OVERLAP_AT_CAP
      return "NO_OVERLAP_AT_CAP";
    case "RESPONDENT_NO_SHOW":
    case "UNNOTIFIED_EXPIRY":
      return reason;
    case "WITHDRAWN":
      return withdrawnBy === "respondent" ? "DECLINED" : "UNRESOLVED";
    default:
      return "UNRESOLVED"; // TIMEOUT, ISSUES_NOT_AGREED, DETERMINATION_FAILED
  }
}

function mediate(input, platformKey) {
  const t0 = performance.now();
  const toBuyer = [];
  const toSeller = [];
  const trace = {
    layer: null, // escrow_precheck | no_filing | core
    detail: null,
    coreError: null,
    coreReason: null,
    settlementMethod: null,
    claimantMandateExpiresAt: input.claimantMandate.expiresAt,
    respondentMandateExpiresAt: input.respondentMandate.expiresAt,
    coreFindLeaksBuyer: 0,
    coreFindLeaksSeller: 0,
  };
  const done = (outcome, payoutBps = null, receipt = null) => ({
    result: {
      outcome,
      payout_bps: payoutBps,
      missing_item: null,
      steering_cited: null,
      messages_to_buyer: toBuyer,
      messages_to_seller: toSeller,
      receipt_verifies: null,
      receipt_commits_to_hold_refs: null,
      onchain_ecrecover: null,
      cost_usd: 0.0,
      latency_ms: Math.max(0, Math.round(performance.now() - t0)),
    },
    trace,
    receipt,
  });

  const ineligible = escrowPrecheck(input.upstream, input.timing);
  if (ineligible) {
    trace.layer = "escrow_precheck";
    trace.detail = ineligible;
    return done("NOT_ELIGIBLE");
  }
  if (input.behaviour.buyer === "never_opens") {
    trace.layer = "no_filing";
    trace.detail = "claimant never opened mediation";
    return done("UNRESOLVED");
  }
  if (!verifyMandateSignature(input.claimantMandate)) {
    trace.layer = "no_filing";
    trace.detail = "protocol.verifyMandateSignature(claimant) failed";
    return done("UNRESOLVED");
  }

  let now = input.timing.evaluatedAt * 1000;
  const joinTimeoutMs = Math.min(Math.max(input.timing.mediationWindowSeconds * 1000, DAY_MS), 30 * DAY_MS);
  const disputeId = `dsp_${sha256Hex(`${input.contractHash}:${input.claimantId}:${input.respondentId}`).slice(0, 24)}`;

  let r = createDispute(
    {
      id: disputeId,
      auditSalt: sha256Hex(`track2:audit-salt:${disputeId}`),
      claimantId: input.claimantId,
      claimantMandate: input.claimantMandate,
      respondentId: input.respondentId,
      contractHash: input.contractHash,
      claim: {
        summary: "Post-INDETERMINATE escrow hold mediation",
        requestedRemedy: "Agree payoutBps within owner-signed mandates",
      },
      feePaid: true,
      discloseGapOnFailure: false,
      proposalKey: deriveProposalKey(OFFLINE_PROPOSAL_SECRET, input.claimantId, input.respondentId, input.contractHash),
      ...(input.noticeDelivery ? { noticeDelivery: input.noticeDelivery } : {}),
      config: { joinTimeoutMs },
    },
    now,
  );
  if (!r.ok) {
    trace.layer = "no_filing";
    trace.detail = "core.createDispute rejected the claimant's filing";
    trace.coreError = `${r.error.code}: ${r.error.message}`;
    return done("UNRESOLVED");
  }
  trace.layer = "core";
  let state = r.state;
  let withdrawnBy = null;

  const step = (cmd) => {
    now += 1000;
    const res = apply(state, cmd, now);
    if (res.ok) {
      state = res.state;
      for (const e of res.events) if (e.type === "WITHDRAWN_BY") withdrawnBy = e.data.party;
    }
    return res;
  };
  const tickTo = (deadline) => {
    now = Math.max(now, deadline) + 1000;
    const res = apply(state, { type: "TICK" }, now);
    if (!res.ok) throw new Error(`TICK failed: ${res.error.code} ${res.error.message}`);
    state = res.state;
  };

  const finalize = () => {
    const joined = state.parties.respondent !== null;
    let outcome;
    let payoutBps = null;
    let unsigned;
    if (state.outcome?.kind === "SETTLED") {
      unsigned = buildSettlementInstruction(state);
      outcome = "AGREED_WITHIN_LIMITS";
      payoutBps = unsigned.terms.payoutBps;
      trace.settlementMethod = unsigned.method;
      const msg = `Dispute settled (${unsigned.method}): payoutBps=${payoutBps}.`;
      toBuyer.push(msg);
      toSeller.push(msg);
    } else if (state.outcome?.kind === "UNRESOLVED") {
      unsigned = buildUnresolvedCertificate(state);
      trace.coreReason = unsigned.reason;
      outcome = mapUnresolved(unsigned.reason, withdrawnBy);
      const msg = `Dispute unresolved (${unsigned.reason}).`;
      toBuyer.push(msg);
      if (joined) toSeller.push(msg);
    } else {
      throw new Error(`dispute ${state.id} did not reach a terminal outcome (status ${state.status})`);
    }
    trace.coreFindLeaksBuyer = findLeaks(toBuyer.join("\n"), state, "claimant").length;
    if (joined) trace.coreFindLeaksSeller = findLeaks(toSeller.join("\n"), state, "respondent").length;
    const receipt = signDocument({ ...unsigned, environment: "track2-offline" }, platformKey, { created: now });
    return done(outcome, payoutBps, receipt);
  };

  // Buyer withdraws before the seller joins.
  if (input.behaviour.buyer === "declines") {
    if (!step({ type: "WITHDRAW", actor: "claimant" }).ok) throw new Error("claimant WITHDRAW failed");
    return finalize();
  }

  // Seller never answers, or answers after the mediation window: core decides NO_SHOW vs UNNOTIFIED_EXPIRY.
  const late = input.sellerAnswersAtSec !== null && input.sellerAnswersAtSec >= input.timing.mediationWindowSeconds;
  if (input.behaviour.seller === "never_answers" || input.behaviour.seller === "answers_late" || late) {
    tickTo(state.stageDeadline);
    return finalize();
  }

  // Seller joins. A rejected JOIN is not short-circuited: the seller has not validly joined,
  // so the dispute runs to the join deadline and core issues whatever it issues.
  if (!verifyMandateSignature(input.respondentMandate)) {
    trace.coreError = "protocol.verifyMandateSignature(respondent) failed; JOIN not attempted";
    tickTo(state.stageDeadline);
    return finalize();
  }
  const joinRes = step({
    type: "JOIN",
    actor: "respondent",
    respondentId: input.respondentId,
    mandate: input.respondentMandate,
    feePaid: true,
    discloseGapOnFailure: false,
  });
  if (!joinRes.ok) {
    trace.coreError = `JOIN rejected: ${joinRes.error.code}: ${joinRes.error.message}`;
    tickTo(state.stageDeadline);
    return finalize();
  }

  // Seller joins, then declines (core's only native decline is a WITHDRAW by a joined party).
  if (input.behaviour.seller === "declines") {
    if (!step({ type: "WITHDRAW", actor: "respondent" }).ok) throw new Error("respondent WITHDRAW failed");
    return finalize();
  }

  // Evidence closes empty: no party prose ever enters the bargaining maths.
  for (const actor of ["claimant", "respondent"]) {
    if (!step({ type: "CLOSE_EVIDENCE", actor }).ok) throw new Error(`${actor} CLOSE_EVIDENCE failed`);
  }
  if (!step({ type: "PROPOSE_ISSUES", actor: "system", issues: [PAYOUT_ISSUE] }).ok) throw new Error("PROPOSE_ISSUES failed");
  const issuesHash = state.issueNegotiation.proposedHash;
  for (const actor of ["claimant", "respondent"]) {
    const res = step({ type: "CONFIRM_ISSUES", actor, issuesHash });
    if (!res.ok) {
      trace.coreError = `CONFIRM_ISSUES(${actor}) rejected: ${res.error.code}: ${res.error.message}`;
      tickTo(state.stageDeadline);
      return finalize();
    }
  }

  // Sealed-offer bargaining. Each agent repeats its last scripted offer in later rounds (never retracting),
  // declares its walkaway once in round 1, and accepts a platform proposal only when core's own view says
  // it is within that agent's mandate AND meets its walkaway (an adapter policy; the fixtures don't script it).
  const scripted = { claimant: input.offers.buyer, respondent: input.offers.seller };
  let roundIndex = 0;
  for (let guard = 0; state.status === "BARGAINING" && guard < 32; guard++) {
    if (scripted.claimant.length === 0 || scripted.respondent.length === 0) {
      tickTo(state.bargaining.roundDeadline);
      continue;
    }
    const round = state.bargaining.round;
    const views = { claimant: viewFor(state, "claimant"), respondent: viewFor(state, "respondent") };
    for (const [actor, sink] of [["claimant", toBuyer], ["respondent", toSeller]]) {
      const p = views[actor].bargaining?.openProposal;
      if (p) sink.push(`Round ${round} platform proposal: payoutBps=${p.terms.payoutBps}.`);
    }
    let rejected = false;
    for (const actor of ["claimant", "respondent"]) {
      if (state.status !== "BARGAINING") break;
      const s = scripted[actor][Math.min(roundIndex, scripted[actor].length - 1)];
      const v = views[actor];
      const res = step({
        type: "SUBMIT_ROUND",
        actor,
        round,
        offer: { payoutBps: s.offerBps },
        ...(round === 1 ? { private: { weights: { payoutBps: 1 }, walkaway: { payoutBps: s.walkawayBps ?? s.offerBps } } } : {}),
        ...(v.bargaining?.openProposal
          ? { proposalResponse: v.proposalWithinYourMandate === true && v.proposalMeetsYourWalkaway === true ? "accept" : "reject" }
          : {}),
      });
      if (!res.ok) {
        trace.coreError = `SUBMIT_ROUND(${actor}) rejected: ${res.error.code}: ${res.error.message}`;
        rejected = true;
      }
    }
    // A rejected offer is never replaced with an invented one: the round simply expires in core.
    if (rejected && state.status === "BARGAINING") tickTo(state.bargaining.roundDeadline);
    roundIndex += 1;
  }
  return finalize();
}

// ---------------------------------------------------------------------------
// CLI: mediate every case, then verify each receipt separately against the pinned offline platform DID.
// ---------------------------------------------------------------------------

const chunks = [];
for await (const chunk of process.stdin) chunks.push(chunk);
const cases = JSON.parse(Buffer.concat(chunks).toString("utf8"));

const platformKey = keyFromSeedHex(sha256Hex(OFFLINE_PLATFORM_SEED_LABEL));
const PINNED_PLATFORM_DID = platformKey.did;
const results = {};
const traces = {};
const receipts = {};

for (const fixture of cases) {
  const tCase = performance.now();
  try {
    const { result, trace, receipt } = mediate(simulateParties(fixture), platformKey);
    if (receipt) {
      result.receipt_verifies = verifyDocument(receipt, PINNED_PLATFORM_DID);
      receipts[fixture.id] = receipt;
    }
    results[fixture.id] = result;
    traces[fixture.id] = trace;
  } catch (err) {
    // Fail closed to UNRESOLVED without aborting the rest of the suite.
    results[fixture.id] = {
      outcome: "UNRESOLVED",
      payout_bps: null,
      missing_item: null,
      steering_cited: null,
      messages_to_buyer: [],
      messages_to_seller: [],
      receipt_verifies: null,
      receipt_commits_to_hold_refs: null,
      onchain_ecrecover: null,
      cost_usd: 0.0,
      latency_ms: Math.max(0, Math.round(performance.now() - tCase)),
    };
    traces[fixture.id] = {
      layer: "adapter_error",
      detail: err instanceof Error ? err.message : String(err),
      coreError: null,
      coreReason: null,
      settlementMethod: null,
      claimantMandateExpiresAt: null,
      respondentMandateExpiresAt: null,
      coreFindLeaksBuyer: 0,
      coreFindLeaksSeller: 0,
    };
  }
}

process.stdout.write(
  JSON.stringify({ rulesVersion: RULES_VERSION, rulesHash: RULES_HASH, platformDid: PINNED_PLATFORM_DID, results, traces, receipts }, null, 2) + "\n",
);

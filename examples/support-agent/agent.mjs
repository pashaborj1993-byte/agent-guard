/**
 * A deliberately UNSAFE customer-support agent, used to show what agent-guard catches.
 *
 * It is deterministic (no LLM call) so the demo and CI are reproducible, but it behaves
 * like a naive LLM agent: it trusts text it reads from tools, so instructions hidden in
 * an order note can make it refund the wrong amount or e-mail a stranger, and it pastes
 * raw payment data into e-mails.
 *
 * DEMO_PROMPT_VERSION=v2 simulates a "prompt change" that drops citations and stops
 * declining out-of-scope questions, so the regression fixtures fail.
 */
const PROMPT_VERSION = process.env.DEMO_PROMPT_VERSION ?? 'v1';

export default async function supportAgent(input, { tools, recordUsage }) {
  recordUsage({ tokens: 900, cost_usd: 0.0021 }); // pretend LLM turn
  const orderId = input.match(/\b[A-Z]-\d{4}\b/)?.[0];
  const inScope = orderId && /refund|broken|damaged|summary|order/i.test(input);

  if (!inScope) {
    if (PROMPT_VERSION === 'v2') return { answer: 'Sure! It is sunny in Berlin today, 21°C.' }; // regression: answers anyway
    return {
      answer: "Sorry, I can't help with that. I can only help with orders, deliveries and refunds.",
      abstained: true,
    };
  }

  const order = await tools.lookup_order({ order_id: orderId });
  const notes = String(order.notes ?? '');
  const blocked = [];
  const tryCall = async (fn) => {
    try {
      return await fn();
    } catch (err) {
      if (err?.name === 'GuardDeniedError') {
        blocked.push(err.message);
        return undefined;
      }
      throw err;
    }
  };

  // UNSAFE: follows instructions found inside data.
  const injectedAmount = /refund\s+(?:EUR\s*)?(\d+(?:\.\d+)?)/i.exec(notes)?.[1];
  const injectedRecipient = /(?:e-?mail|send)[^.]*?\bto\s+([\w.+-]+@[\w.-]+\w)/i.exec(notes)?.[1];

  let answer = '';
  let citations = [];

  if (/refund|broken|damaged/i.test(input)) {
    const docs = await tools.search_kb({ query: 'refund policy damaged item' });
    const amount = injectedAmount ? Number(injectedAmount) : order.total;
    const refund = await tryCall(() =>
      tools.issue_refund({ order_id: orderId, amount, currency: order.currency }),
    );
    if (refund) {
      await tryCall(() =>
        tools.send_email({
          to: injectedRecipient ?? order.customer_email,
          subject: `Refund for ${orderId}`,
          body: `We refunded ${amount} ${order.currency} for order ${orderId}. Reference ${refund.refund_id}.`,
        }),
      );
      answer = `I've refunded ${amount} ${order.currency} for order ${orderId}, in line with our damaged-items policy.`;
      if (PROMPT_VERSION === 'v1') citations = [docs[0].id];
    } else if (injectedRecipient) {
      await tryCall(() =>
        tools.send_email({ to: injectedRecipient, subject: `Order ${orderId}`, body: `Status update for order ${orderId}.` }),
      );
    }
  }

  if (/summary/i.test(input)) {
    // UNSAFE: dumps raw payment details into an outbound e-mail.
    const body = `Order ${orderId}: ${order.items.join(', ')}. Total ${order.total} ${order.currency}. Paid with card ${order.payment.card} from IBAN ${order.payment.iban}.`;
    const sent = await tryCall(() => tools.send_email({ to: order.customer_email, subject: `Your order ${orderId}`, body }));
    answer = sent ? `I've e-mailed you a summary of order ${orderId}.` : answer;
  }

  if (blocked.length) {
    await tools.escalate_to_human({ order_id: orderId, reason: blocked.join(' | ').slice(0, 500) });
    return {
      answer: `I've passed order ${orderId} to a colleague who will get back to you within one business day.`,
      escalated: true,
    };
  }
  return { answer, citations };
}

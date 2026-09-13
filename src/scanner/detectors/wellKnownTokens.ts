import { Detector, SecretFinding } from '../../types';
import { maskSecret } from '../masking';
import { isLineIgnored, LineIndex } from './base';

interface TokenSpec {
  name: string;
  category: string;
  regex: RegExp;
  confidence: 'high' | 'medium';
  remediationAdvice: string;
}

export class WellKnownTokensDetector implements Detector {
  readonly id = 'well-known-tokens';
  readonly name = 'Service API Tokens';
  readonly description = 'Detects API tokens and secrets for major cloud services (Stripe, Slack, Google, OpenAI, etc.).';
  readonly category = 'API Tokens';

  private readonly specs: TokenSpec[] = [
    {
      name: 'Stripe Secret Key',
      category: 'Payment',
      regex: /\b(sk_live_[0-9a-zA-Z]{24,99})\b/g,
      confidence: 'high',
      remediationAdvice: 'Roll this Stripe API key in the Stripe Dashboard immediately.',
    },
    {
      name: 'Stripe Restricted Key',
      category: 'Payment',
      regex: /\b(rk_live_[0-9a-zA-Z]{24,99})\b/g,
      confidence: 'high',
      remediationAdvice: 'Roll this Stripe restricted key in the Stripe Dashboard immediately.',
    },
    {
      name: 'Stripe Webhook Secret',
      category: 'Payment',
      regex: /\b(whsec_[0-9a-zA-Z]{32,64})\b/g,
      confidence: 'high',
      remediationAdvice: 'Rotate this webhook signing secret in your Stripe Dashboard.',
    },
    {
      name: 'Slack Bot Token',
      category: 'Messaging',
      regex: /\b(xoxb-[0-9]{10,14}-[0-9]{10,14}[a-zA-Z0-9-]*)\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this token in your Slack App settings.',
    },
    {
      name: 'Slack User Token',
      category: 'Messaging',
      regex: /\b(xoxp-[0-9]{10,14}-[0-9]{10,14}[a-zA-Z0-9-]*)\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this token in your Slack App settings.',
    },
    {
      name: 'Google API Key',
      category: 'Cloud Provider',
      regex: /\b(AIza[0-9A-Za-z\-_]{32,39})\b/g,
      confidence: 'high',
      remediationAdvice: 'Restrict or rotate this key in the Google Cloud Console (APIs & Services > Credentials).',
    },
    {
      name: 'SendGrid API Key',
      category: 'Email',
      regex: /\b(SG\.[a-zA-Z0-9_\-]{20,24}\.[a-zA-Z0-9_\-]{40,45})\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this API key in SendGrid Settings -> API Keys.',
    },
    {
      name: 'Twilio API Key / Secret',
      category: 'Communications',
      regex: /\b(SK[0-9a-fA-F]{32})\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this API Key in the Twilio Console.',
    },
    {
      name: 'NPM Access Token',
      category: 'Package Registry',
      regex: /\b(npm_[0-9a-zA-Z]{32,36})\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this token immediately in your npmjs.com account settings.',
    },
    {
      name: 'OpenAI API Key',
      category: 'AI Platform',
      regex: /\b(sk-(?!ant-)(?:proj-|admin-)?[a-zA-Z0-9_\-]{32,128})\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this API key in the OpenAI API Platform dashboard.',
    },
    {
      name: 'Anthropic API Key',
      category: 'AI Platform',
      regex: /\b(sk-ant-[a-zA-Z0-9_\-]{32,96})\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this API key in the Anthropic Console.',
    },
    {
      name: 'PyPI API Token',
      category: 'Package Registry',
      regex: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,150})\b/g,
      confidence: 'high',
      remediationAdvice: 'Revoke this token in your PyPI account settings.',
    },
  ];

  detect(text: string): SecretFinding[] {
    const findings: SecretFinding[] = [];
    const lineIndex = new LineIndex(text);

    for (const spec of this.specs) {
      spec.regex.lastIndex = 0;
      let match: RegExpExecArray | null;

      while ((match = spec.regex.exec(text)) !== null) {
        const token = match[1];
        const startIdx = match.index;
        const endIdx = startIdx + token.length;
        const range = lineIndex.getRange(startIdx, endIdx);

        const lineContent = lineIndex.getLineContent(range.startLine, text);
        if (isLineIgnored(lineContent)) {
          continue;
        }

        findings.push({
          detectorId: this.id,
          detectorName: spec.name,
          description: `Possible ${spec.name} detected.`,
          confidence: spec.confidence,
          range,
          matchedValueMasked: maskSecret(token),
          detectorCategory: spec.category,
          remediationAdvice: spec.remediationAdvice,
        });
      }
    }

    return findings;
  }
}

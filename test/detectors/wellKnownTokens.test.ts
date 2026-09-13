import * as assert from 'assert';
import { WellKnownTokensDetector } from '../../src/scanner/detectors/wellKnownTokens';

describe('Well-Known Tokens Detector', () => {
  const detector = new WellKnownTokensDetector();

  it('detects live Stripe API keys and secrets', () => {
    const fakeStripeSecret = ['sk', 'live', 'fake1234567890abcdef1234567890'].join('_');
    const fakeWebhookSecret = ['whsec', 'fake1234567890abcdef1234567890abcdef1234'].join('_');
    const code = `
      const stripeSecret = "${fakeStripeSecret}";
      const webhookSecret = "${fakeWebhookSecret}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
    assert.ok(findings.some((f) => f.detectorName === 'Stripe Secret Key'));
    assert.ok(findings.some((f) => f.detectorName === 'Stripe Webhook Secret'));
  });

  it('detects Slack bot and user tokens', () => {
    const fakeBotToken = ['xoxb', '123456789012', '123456789012', 'fakeFakeFakeFakeFake123'].join('-');
    const fakeUserToken = ['xoxp', '123456789012', '123456789012', 'fakeFakeFakeFakeFake123'].join('-');
    const code = `
      const botToken = "${fakeBotToken}";
      const userToken = "${fakeUserToken}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
    assert.ok(findings.some((f) => f.detectorName === 'Slack Bot Token'));
    assert.ok(findings.some((f) => f.detectorName === 'Slack User Token'));
  });

  it('detects Google Cloud API keys', () => {
    const fakeGoogleKey = 'AIza' + 'SyFakeKey1234567890abcdefghijklm';
    const code = `const apiKey = "${fakeGoogleKey}";`;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'Google API Key');
    assert.strictEqual(findings[0].confidence, 'high');
  });

  it('detects SendGrid and Twilio credentials', () => {
    const fakeSendGrid = ['SG', 'fakeKeyPart12345678901', 'fakeKeyPart223456789012345678901234567890123'].join('.');
    const fakeTwilio = 'S' + 'K' + '1234567890abcdef1234567890abcdef';
    const code = `
      const sendgrid = "${fakeSendGrid}";
      const twilioKey = "${fakeTwilio}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
    assert.ok(findings.some((f) => f.detectorName === 'SendGrid API Key'));
    assert.ok(findings.some((f) => f.detectorName === 'Twilio API Key / Secret'));
  });

  it('detects NPM access tokens', () => {
    const fakeNpm = ['npm', 'fake1234567890abcdef1234567890ab'].join('_');
    const code = fakeNpm;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 1);
    assert.strictEqual(findings[0].detectorName, 'NPM Access Token');
  });

  it('detects OpenAI and Anthropic API keys', () => {
    const fakeOpenAi = ['sk', 'proj', 'fakeOpenAiKey1234567890abcdef1234567890abcdef1234567890'].join('-');
    const fakeAnthropic = ['sk', 'ant', 'fakeAnthropicKey1234567890abcdef1234567890abcdef'].join('-');
    const code = `
      const openai = "${fakeOpenAi}";
      const claude = "${fakeAnthropic}";
    `;
    const findings = detector.detect(code);
    assert.strictEqual(findings.length, 2);
  });
});

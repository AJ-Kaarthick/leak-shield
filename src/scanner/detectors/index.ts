import { CustomPatternConfig, Detector } from '../../types';
import { AwsDetector } from './aws';
import { CustomPatternDetector } from './customPattern';
import { DatabaseUrlDetector } from './databaseUrl';
import { GenericSecretDetector } from './genericSecret';
import { GitHubDetector } from './github';
import { JwtDetector } from './jwt';
import { PrivateKeyDetector } from './privateKey';
import { WellKnownTokensDetector } from './wellKnownTokens';

export {
  AwsDetector,
  GitHubDetector,
  PrivateKeyDetector,
  WellKnownTokensDetector,
  JwtDetector,
  DatabaseUrlDetector,
  GenericSecretDetector,
  CustomPatternDetector,
};

export function createDefaultDetectors(
  minEntropy = 3.2,
  customConfigs: CustomPatternConfig[] = [],
  disabledDetectors: string[] = []
): Detector[] {
  const disabledSet = new Set(disabledDetectors);
  const builtInDetectors: Detector[] = [
    new AwsDetector(),
    new GitHubDetector(),
    new PrivateKeyDetector(),
    new WellKnownTokensDetector(),
    new JwtDetector(),
    new DatabaseUrlDetector(),
    new GenericSecretDetector(minEntropy),
  ].filter((d) => !disabledSet.has(d.id));

  const detectors: Detector[] = [...builtInDetectors];

  for (const custom of customConfigs) {
    if (disabledSet.has(`custom-${custom.id}`)) {
      continue;
    }
    const customDetector = new CustomPatternDetector(custom);
    if (customDetector.isValid()) {
      detectors.push(customDetector);
    }
  }

  return detectors;
}

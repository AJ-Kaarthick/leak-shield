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
  customConfigs: CustomPatternConfig[] = []
): Detector[] {
  const detectors: Detector[] = [
    new AwsDetector(),
    new GitHubDetector(),
    new PrivateKeyDetector(),
    new WellKnownTokensDetector(),
    new JwtDetector(),
    new DatabaseUrlDetector(),
    new GenericSecretDetector(minEntropy),
  ];

  for (const custom of customConfigs) {
    const customDetector = new CustomPatternDetector(custom);
    if (customDetector.isValid()) {
      detectors.push(customDetector);
    }
  }

  return detectors;
}

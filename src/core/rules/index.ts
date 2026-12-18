import { authorisationRules } from './authorisation';
import { approvalRules } from './approval';
import { containmentRules } from './containment';
import { launchRules } from './launch';
import { identityRules } from './identity';
import type { Rule } from '../types';

export const rules: Rule[] = [
  ...identityRules,
  ...authorisationRules,
  ...approvalRules,
  ...containmentRules,
  ...launchRules,
];

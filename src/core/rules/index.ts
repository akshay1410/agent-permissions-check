import { authorisationRules } from './authorisation';
import { approvalRules } from './approval';
import { containmentRules } from './containment';
import { launchRules } from './launch';
import { exposureRules } from './exposure';
import { agentSettingsRules } from './agent-settings';
import { vscodeSettingsRules } from './vscode-settings';
import { identityRules } from './identity';
import { instructionRules } from './instructions';
import { codexRules } from './codex';
import { CONTROLS, type Rule } from '../types';

/** Listed by control, then by id, so the rule list and the rules page read in order. */
export const rules: Rule[] = [
  ...identityRules,
  ...authorisationRules,
  ...approvalRules,
  ...containmentRules,
  ...launchRules,
  ...exposureRules,
  ...agentSettingsRules,
  ...vscodeSettingsRules,
  ...instructionRules,
  ...codexRules,
].sort((a, b) => CONTROLS.indexOf(a.control) - CONTROLS.indexOf(b.control) || a.id.localeCompare(b.id));

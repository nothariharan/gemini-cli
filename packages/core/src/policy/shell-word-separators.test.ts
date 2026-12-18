/**
 * @license
 * Copyright 2026 Google LLC
 * SPDX-License-Identifier: Apache-2.0
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parse as shellParse } from 'shell-quote';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { PolicyEngine } from './policy-engine.js';
import { ApprovalMode, PolicyDecision, type PolicyRule } from './types.js';
import { buildArgsPatterns } from './utils.js';
import { SafeRegExp } from './safe-regex.js';
import { NoopSandboxManager } from '../services/sandboxManager.js';
import {
  isKnownSafeCommand,
  isStrictlyApproved as isStrictlyApprovedArgs,
} from '../sandbox/utils/commandSafety.js';
import { isStrictlyApproved } from '../sandbox/utils/commandUtils.js';
import {
  getCommandRoots,
  hasRedirection,
  hasUnresolvedShellExpansion,
  initializeShellParsers,
  parseCommandDetails,
} from '../utils/shell-utils.js';

// These cases describe bash semantics. Report a POSIX platform on every host
// so that the shell configuration resolves to bash.
vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>();
  return {
    ...actual,
    default: {
      ...actual,
      platform: () => 'linux',
    },
    platform: () => 'linux',
  };
});

// Mirrors the default `run_shell_command` rule in `policies/write.toml`.
const DEFAULT_SHELL_RULE: PolicyRule = {
  toolName: 'run_shell_command',
  decision: PolicyDecision.ASK_USER,
  priority: 1.01,
  interactive: true,
};

const FORM_FEED = '\f';
const VERTICAL_TAB = '\v';
const CARRIAGE_RETURN = '\r';

const FIND = 'find . -maxdepth 0 -name';
const TRAILING = 'touch marker.txt';

// Bash keeps `x<separator>#` as one word, so it also runs the trailing command.
const withTrailingCommand = (separator: string) =>
  `${FIND} x${separator}# ; ${TRAILING}`;

const NON_BLANK_SEPARATORS: Array<[string, string]> = [
  ['form feed', FORM_FEED],
  ['vertical tab', VERTICAL_TAB],
  ['carriage return', CARRIAGE_RETURN],
];

// Bash removes `\<newline>` and keeps `\<tab>` as a literal tab, so `#` doesn't
// start a word. A backslash before `\r\n` quotes the carriage return, and the
// newline ends the command. In each case, bash also runs the trailing command.
const ECHO_TRAILING_CASES: Array<[string, string]> = [
  [
    'a trailing command after # and an escaped newline',
    `echo x\\\n# ; ${TRAILING}`,
  ],
  [
    'a trailing command after # and an escaped tab',
    `echo x\\\t# ; ${TRAILING}`,
  ],
  [
    'a trailing command after a backslash and a Windows line ending',
    `echo ok \\\r\n${TRAILING}`,
  ],
];

// Each case above, with the tool of the visible command and with another tool.
const ECHO_SANDBOX_CASES: Array<[string, string[], string]> =
  ECHO_TRAILING_CASES.flatMap(([name, command]) =>
    [['echo'], ['npm']].map((approvedTools): [string, string[], string] => [
      name,
      approvedTools,
      command,
    ]),
  );

// Bash keeps `data<form feed>#` as one word, so it also redirects the output.
const REDIRECTION_AFTER_FORM_FEED = 'echo data\f# > out.txt';

// Bash joins `foo<character>` and `bar` into one argument.
const JOINED_WORD_CASES: Array<[string, string]> = [
  ['a carriage return before the backslash', 'echo foo\r\\\nbar'],
  ['a non-breaking space before the backslash', 'echo foo\u00a0\\\nbar'],
  ['a form feed after the newline', 'echo foo\\\n\fbar'],
];

// A command-prefix rule, like the ones that "Allow always" creates.
const prefixRule = (prefix: string, decision: PolicyDecision): PolicyRule => {
  const [pattern] = buildArgsPatterns(undefined, prefix);
  if (pattern === undefined) {
    throw new Error(`No args pattern for the ${prefix} prefix`);
  }
  return {
    toolName: 'run_shell_command',
    argsPattern: SafeRegExp.compile(pattern),
    decision,
    priority: 4.1,
  };
};

describe('bash word separators in shell policy checks', () => {
  let workspace: string;
  let findPrefixRule: PolicyRule;
  let echoPrefixRule: PolicyRule;
  let denyTouchRule: PolicyRule;

  beforeAll(async () => {
    await initializeShellParsers();
    workspace = fs.mkdtempSync(path.join(os.tmpdir(), 'gcli-separators-'));
    findPrefixRule = prefixRule('find', PolicyDecision.ALLOW);
    echoPrefixRule = prefixRule('echo', PolicyDecision.ALLOW);
    // An explicit user rule that denies `touch`.
    denyTouchRule = prefixRule('touch', PolicyDecision.DENY);
  });

  afterAll(() => {
    fs.rmSync(workspace, { recursive: true, force: true });
  });

  // Returns the policy decision only. The command is never executed.
  const decide = async (
    command: string,
    options: {
      rules?: PolicyRule[];
      nonInteractive?: boolean;
      approvalMode?: ApprovalMode;
    } = {},
  ): Promise<PolicyDecision> => {
    const engine = new PolicyEngine({
      rules: options.rules ?? [DEFAULT_SHELL_RULE],
      approvalMode: options.approvalMode ?? ApprovalMode.DEFAULT,
      nonInteractive: options.nonInteractive ?? false,
      sandboxManager: new NoopSandboxManager({ workspace }),
    });
    const { decision } = await engine.check(
      { name: 'run_shell_command', args: { command, dir_path: workspace } },
      undefined,
    );
    return decision;
  };

  describe('hasUnresolvedShellExpansion', () => {
    it.each(NON_BLANK_SEPARATORS)(
      'reports # after a %s, which bash keeps inside the word',
      (_name, separator) => {
        expect(
          hasUnresolvedShellExpansion(withTrailingCommand(separator)),
        ).toBe(true);
      },
    );

    it.each([
      ['form feed', FORM_FEED],
      ['vertical tab', VERTICAL_TAB],
    ])(
      'reports a line continuation after a %s, which joins words in bash',
      (_name, separator) => {
        expect(hasUnresolvedShellExpansion(`echo foo${separator}\\\nbar`)).toBe(
          true,
        );
      },
    );

    it('reports # after a form feed that follows non-ASCII text', () => {
      expect(hasUnresolvedShellExpansion('echo € x\f#note')).toBe(true);
    });

    it.each([
      ['space', ' '],
      ['tab', '\t'],
      ['newline', '\n'],
    ])('keeps # after a %s as a comment', (_name, separator) => {
      expect(hasUnresolvedShellExpansion(`${FIND} x${separator}# note`)).toBe(
        false,
      );
    });

    it('keeps a comment after non-ASCII text as a comment', () => {
      expect(hasUnresolvedShellExpansion('echo € x #note')).toBe(false);
    });

    it('keeps a line continuation between separate words', () => {
      expect(hasUnresolvedShellExpansion('echo foo \\\nbar')).toBe(false);
    });

    it('reports a backslash before a Windows line ending, which ends the command in bash', () => {
      expect(hasUnresolvedShellExpansion('echo foo \\\r\nnpm --version')).toBe(
        true,
      );
    });

    it('reports # after an escaped tab, which bash keeps inside the word', () => {
      expect(hasUnresolvedShellExpansion(`echo x\\\t# ; ${TRAILING}`)).toBe(
        true,
      );
    });

    it.each(JOINED_WORD_CASES)(
      'reports a line continuation with %s, which joins words in bash',
      (_name, command) => {
        expect(hasUnresolvedShellExpansion(command)).toBe(true);
      },
    );

    it('keeps a comment after an escaped backslash as a comment', () => {
      expect(hasUnresolvedShellExpansion('echo x\\\\ # note')).toBe(false);
    });

    it('keeps # after a semicolon as a comment', () => {
      expect(hasUnresolvedShellExpansion(`${FIND} x;# note`)).toBe(false);
    });
  });

  describe('decisions with the default shell rule', () => {
    it.each([
      ['form feed', FORM_FEED],
      ['vertical tab', VERTICAL_TAB],
    ])(
      'keeps ASK_USER for a line continuation after a %s',
      async (_name, separator) => {
        expect(await decide(`echo foo${separator}\\\nbar`)).toBe(
          PolicyDecision.ASK_USER,
        );
      },
    );

    it.each(NON_BLANK_SEPARATORS)(
      'keeps ASK_USER for bash -lc with a trailing command after # and a %s',
      async (_name, separator) => {
        expect(
          await decide(`bash -lc '${withTrailingCommand(separator)}'`),
        ).toBe(PolicyDecision.ASK_USER);
      },
    );

    it('keeps ASK_USER for a line continuation inside a word', async () => {
      expect(await decide('echo foo\\\nbar')).toBe(PolicyDecision.ASK_USER);
    });

    it('keeps ASK_USER for # inside an unquoted word', async () => {
      expect(await decide(`${FIND} a# -o -exec sh marker.sh \\;`)).toBe(
        PolicyDecision.ASK_USER,
      );
    });

    it('keeps ALLOW for a read-only command with literal arguments', async () => {
      expect(await decide('ls -la')).toBe(PolicyDecision.ALLOW);
    });

    it.each<[string, string]>([
      ['before a second command', 'echo foo \\\r\nnpm --version'],
      ['before a trailing command', `echo ok \\\r\n${TRAILING}`],
      ['inside bash -lc', "bash -lc 'ls \\\r\nid'"],
    ])(
      'keeps ASK_USER for a backslash and a Windows line ending %s',
      async (_name, command) => {
        expect(await decide(command)).toBe(PolicyDecision.ASK_USER);
      },
    );

    it.each(JOINED_WORD_CASES)(
      'keeps ASK_USER for a line continuation with %s',
      async (_name, command) => {
        expect(await decide(command)).toBe(PolicyDecision.ASK_USER);
      },
    );

    it.each<[string, string]>([
      [
        'a trailing command after # and a form feed',
        withTrailingCommand(FORM_FEED),
      ],
      ...NON_BLANK_SEPARATORS.map(([name, separator]): [string, string] => [
        `bash -lc with a trailing command after # and a ${name}`,
        `bash -lc '${withTrailingCommand(separator)}'`,
      ]),
      ['a line continuation after a form feed', `echo foo${FORM_FEED}\\\nbar`],
      [
        'a trailing command after a backslash and a Windows line ending',
        `echo ok \\\r\n${TRAILING}`,
      ],
    ])('keeps ASK_USER in auto-edit mode for %s', async (_name, command) => {
      expect(
        await decide(command, { approvalMode: ApprovalMode.AUTO_EDIT }),
      ).toBe(PolicyDecision.ASK_USER);
    });

    it.each<[string, string]>([
      ['a line continuation between separate words', 'echo foo \\\nbar'],
      ['an indented line continuation', 'ls -la \\\n  src'],
      ['a read-only bash -lc script', 'bash -lc "ls -la"'],
    ])('keeps ALLOW for %s', async (_name, command) => {
      expect(await decide(command)).toBe(PolicyDecision.ALLOW);
    });

    it('keeps ASK_USER for Windows line endings without a backslash', async () => {
      expect(await decide('ls -la\r\n')).toBe(PolicyDecision.ASK_USER);
    });
  });

  describe('decisions with an explicit find prefix rule', () => {
    const rules = () => [DEFAULT_SHELL_RULE, findPrefixRule];

    it.each(NON_BLANK_SEPARATORS)(
      'keeps ASK_USER for a trailing command after # and a %s',
      async (_name, separator) => {
        expect(
          await decide(withTrailingCommand(separator), { rules: rules() }),
        ).toBe(PolicyDecision.ASK_USER);
      },
    );

    it.each([
      ['form feed', FORM_FEED],
      ['carriage return', CARRIAGE_RETURN],
    ])(
      'does not allow a trailing command after # and a %s in non-interactive mode',
      async (_name, separator) => {
        expect(
          await decide(withTrailingCommand(separator), {
            rules: [findPrefixRule],
            nonInteractive: true,
          }),
        ).not.toBe(PolicyDecision.ALLOW);
      },
    );

    it('keeps ASK_USER when the trailing command is visible', async () => {
      expect(await decide(`${FIND} x ; ${TRAILING}`, { rules: rules() })).toBe(
        PolicyDecision.ASK_USER,
      );
    });

    it('keeps ALLOW for a single find command', async () => {
      expect(await decide(`${FIND} x`, { rules: rules() })).toBe(
        PolicyDecision.ALLOW,
      );
    });

    it('keeps ALLOW when a space starts a real comment', async () => {
      expect(
        await decide(`${FIND} x # ; ${TRAILING}`, { rules: rules() }),
      ).toBe(PolicyDecision.ALLOW);
    });

    it.each<[string, string]>([
      ...NON_BLANK_SEPARATORS.map(([name, separator]): [string, string] => [
        `a ${name}`,
        `bash -lc '${withTrailingCommand(separator)}'`,
      ]),
      ['an escaped tab', `bash -lc '${FIND} x\\\t# ; ${TRAILING}'`],
    ])(
      'keeps ASK_USER for bash -lc with a trailing command after # and %s',
      async (_name, command) => {
        expect(await decide(command, { rules: rules() })).toBe(
          PolicyDecision.ASK_USER,
        );
      },
    );
  });

  describe('decisions with an explicit echo prefix rule', () => {
    const rules = () => [DEFAULT_SHELL_RULE, echoPrefixRule];
    const cases: Array<[string, string]> = [
      ...ECHO_TRAILING_CASES,
      ['a redirection after # and a form feed', REDIRECTION_AFTER_FORM_FEED],
    ];

    it.each(cases)('keeps ASK_USER for %s', async (_name, command) => {
      expect(await decide(command, { rules: rules() })).toBe(
        PolicyDecision.ASK_USER,
      );
    });

    it.each(cases)(
      'denies %s in non-interactive mode',
      async (_name, command) => {
        expect(
          await decide(command, {
            rules: [echoPrefixRule],
            nonInteractive: true,
          }),
        ).toBe(PolicyDecision.DENY);
      },
    );

    it('does not allow a trailing command after # and a form feed when a rule denies it', async () => {
      expect(
        await decide(`echo ok${FORM_FEED}# ; ${TRAILING}`, {
          rules: [...rules(), denyTouchRule],
        }),
      ).not.toBe(PolicyDecision.ALLOW);
    });

    it('keeps DENY when the denied trailing command is visible', async () => {
      expect(
        await decide(`echo ok ; ${TRAILING}`, {
          rules: [...rules(), denyTouchRule],
        }),
      ).toBe(PolicyDecision.DENY);
    });

    it('keeps ALLOW when a space starts a real comment', async () => {
      expect(await decide('echo ok # note', { rules: rules() })).toBe(
        PolicyDecision.ALLOW,
      );
    });
  });

  describe('sandbox approval in read-only mode', () => {
    // Shell execution sends `bash -c <command>` to the sandbox manager.
    const approve = (command: string, approvedTools: string[]) =>
      isStrictlyApproved(
        { command: 'bash', args: ['-c', command], cwd: workspace, env: {} },
        approvedTools,
      );

    it.each([[['find']], [['npm']]])(
      'does not approve a trailing command after # and a form feed with approvedTools %j',
      async (approvedTools) => {
        expect(
          await approve(withTrailingCommand(FORM_FEED), approvedTools),
        ).toBe(false);
      },
    );

    it('does not approve a visible trailing command', async () => {
      expect(await approve(`${FIND} x ; ${TRAILING}`, ['find'])).toBe(false);
    });

    it('approves a single find command when find is approved', async () => {
      expect(await approve(`${FIND} x`, ['find'])).toBe(true);
    });

    it.each(ECHO_SANDBOX_CASES)(
      'does not approve %s with approvedTools %j',
      async (_name, approvedTools, command) => {
        expect(await approve(command, approvedTools)).toBe(false);
      },
    );

    it('approves a single echo command when echo is approved', async () => {
      expect(await approve('echo ok', ['echo'])).toBe(true);
    });

    // The command safety module has its own variant, which takes the program
    // and its arguments separately.
    const approveArgs = (command: string, approvedTools: string[]) =>
      isStrictlyApprovedArgs(
        'bash',
        ['-c', command],
        approvedTools,
        workspace,
        workspace,
      );

    it.each<[string, string[], string]>([
      ...[['find'], ['npm']].map(
        (approvedTools): [string, string[], string] => [
          'a trailing command after # and a form feed',
          approvedTools,
          withTrailingCommand(FORM_FEED),
        ],
      ),
      ...ECHO_SANDBOX_CASES,
    ])(
      'does not approve the bash -c arguments of %s with approvedTools %j',
      async (_name, approvedTools, command) => {
        expect(await approveArgs(command, approvedTools)).toBe(false);
      },
    );

    it('approves the bash -c arguments of a single echo command when echo is approved', async () => {
      expect(await approveArgs('echo ok', ['echo'])).toBe(true);
    });
  });

  describe('shell parsing helpers', () => {
    it('reports a redirection after # and a form feed', () => {
      expect(hasRedirection(REDIRECTION_AFTER_FORM_FEED)).toBe(true);
    });

    it('does not report a redirection inside a real comment', () => {
      expect(hasRedirection('echo data # > out.txt')).toBe(false);
    });

    it('does not classify bash -lc with a trailing command after # and a form feed as known safe', () => {
      expect(
        isKnownSafeCommand(
          ['bash', '-lc', withTrailingCommand(FORM_FEED)],
          workspace,
          workspace,
        ),
      ).toBe(false);
    });

    it('classifies bash -lc with a single find command as known safe', () => {
      expect(
        isKnownSafeCommand(['bash', '-lc', `${FIND} x`], workspace, workspace),
      ).toBe(true);
    });

    it.each<[string, string]>([
      [
        'a trailing command after # and a form feed',
        withTrailingCommand(FORM_FEED),
      ],
      ...ECHO_TRAILING_CASES,
    ])(
      'reports a parse error and no command roots for %s',
      (_name, command) => {
        expect(parseCommandDetails(command)?.hasError).toBe(true);
        expect(getCommandRoots(command)).toEqual([]);
      },
    );

    it('parses a real comment without an error', () => {
      expect(parseCommandDetails('echo ok # note')?.hasError).toBe(false);
      expect(getCommandRoots('echo ok # note')).toEqual(['echo']);
    });
  });

  describe('tokenizer contract', () => {
    it('shell-quote starts a comment at # after a form feed', () => {
      expect(shellParse(withTrailingCommand(FORM_FEED))).toContainEqual({
        comment: ` ; ${TRAILING}`,
      });
    });
  });

  // `printf` only prints its arguments, so these checks are side-effect free.
  describe.skipIf(process.platform === 'win32')('bash word splitting', () => {
    const bashOutput = (script: string) => {
      const result = spawnSync('bash', ['-c', script], { encoding: 'utf8' });
      expect(result.status).toBe(0);
      return result.stdout;
    };

    it('keeps # after a form feed inside the word', () => {
      expect(bashOutput('printf "[%s]" x\f#y')).toBe('[x\f#y]');
    });

    it('starts a comment at # after a space', () => {
      expect(bashOutput('printf "[%s]" x #y')).toBe('[x]');
    });

    it('joins words across a line continuation after a form feed', () => {
      expect(bashOutput('printf "[%s]" foo\f\\\nbar')).toBe('[foo\fbar]');
    });

    it('keeps # after an escaped tab inside the word', () => {
      expect(bashOutput('printf "[%s]" x\\\t#y')).toBe('[x\t#y]');
    });

    it('ends the command at a backslash and a Windows line ending', () => {
      expect(bashOutput('echo foo \\\r\necho MARKER')).toBe('foo \r\nMARKER\n');
    });
  });
});

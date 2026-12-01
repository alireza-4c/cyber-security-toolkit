# Contributing

Thank you for considering a contribution.

## Before opening a pull request

1. Explain the problem the change solves.
2. Keep changes focused and include clear documentation.
3. Test scripts in an isolated lab or disposable environment.
4. Include expected output and relevant platform/version details.
5. Check that the change does not expose credentials, tokens, private keys, personal data, customer data, server addresses, or internal infrastructure details.
6. Confirm that you have the right to publish all submitted code and assets.

## Security and quality requirements

- Prefer safe defaults and read-only behavior.
- Require explicit confirmation before destructive or privileged actions.
- Do not hard-code passwords, tokens, API keys, or private endpoints.
- Avoid shell command construction from untrusted input.
- Document permissions, side effects, limitations, and rollback steps.
- Never submit live malware, credential theft functionality, persistence, stealth, or unauthorized exploitation code.

## Pull request checklist

- [ ] Documentation updated.
- [ ] Tested in an authorized environment.
- [ ] No secrets or private data included.
- [ ] Dependencies and licenses reviewed.
- [ ] Safety implications and required privileges documented.

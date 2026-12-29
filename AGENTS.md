# Agent guidance

## Brand and writing

Before changing visual identity, interface text, or public-facing copy, read the
relevant [brand and writing guide](https://github.com/muchdogesec/agent-guidance/tree/main/docs/brand) in the
internal `muchdogesec/agent-guidance` repository. Use the [public brand kit](https://xn--8k8h.dogesec.com/)
for logo files, colour tokens, and product names.

## Product website template

Follow the [shared www template guidance](https://github.com/muchdogesec/agent-guidance/blob/main/docs/brand/visual-identity.md#product-website-template).
Keep shared layouts, components, styling and interactions aligned across all five
sites. Keep product-specific content, branding, integrations and offers intact.

Run `python3 .github/site_parity.py /path/to/ctibutler-website` against the
CTI Butler revision pinned in `.github/workflows/site-parity.yml`. Build with
`bundle exec jekyll build`, then run `node .github/rendered_parity.cjs` with
Chrome installed and playwright-core on NODE_PATH as in the workflow. Add a
browser check for each new page type. For a shared change, test all five sites
against the proposed CTI Butler template and update the pin together. Keep the
reference commit reachable from CTI Butler main.

## AI agent examples on product websites

When changing an app tool, REST operation, connector, setup prompt, permission
or plan, compare the app and its www /ai-agents/ examples in the same task.
Check website edits against the released app too. Follow the latest
[product integration release steps](https://github.com/muchdogesec/agent-guidance/blob/main/docs/platform/product-integrations.md)
in the canonical agent-guidance checkout. Review the five tasks, access notes
and prompts, regenerate the page and run sync and browser checks. Ship and
verify both sides together on authorised releases. Never advertise unreleased
actions. Apply shared picker changes to all six product websites.

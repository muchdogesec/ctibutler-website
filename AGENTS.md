# Agent guidance

## Brand and writing

Before changing visual identity, interface text, or public-facing copy, read the
relevant [brand and writing guide](https://github.com/muchdogesec/agent-guidance/tree/main/docs/brand) in the
internal `muchdogesec/agent-guidance` repository. Use the [public brand kit](https://xn--8k8h.dogesec.com/)
for logo files, colour tokens, and product names.

## Product website template

Follow the [shared www template guidance](https://github.com/muchdogesec/agent-guidance/blob/main/docs/brand/visual-identity.md#product-website-template).
Keep all five product homepages in sync. Run
`python3 .github/homepage_parity.py /path/to/approved/ctibutler-website`
with the reference revision in `.github/workflows/homepage-parity.yml`.
For a coordinated redesign, test all five against the proposed CTI Butler
checkout, then update the reference on every site together.

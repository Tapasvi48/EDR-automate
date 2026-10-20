# Owner and line of business (LOB)

Every asset and every seed can carry an **owner** and a **LOB** (line of business).

## Which value is shown

1. **The asset's own value wins.** If you set an owner or LOB on an asset (Run workflow → Set owner & LOB, or the
   asset panel), that value is shown and used for that asset.
2. **The seed's value is the fallback.** When an asset has no value of its own, it shows the owner and LOB of the
   seed it was found under.
3. **Clearing the asset's value** (saving an empty owner or LOB) removes its override, so it falls back to the seed
   again.

## What changing a seed does

- Editing a seed's owner or LOB (seed drawer → Edit owner & LOB) changes the seed.
- Assets that have their **own** owner or LOB keep them. Only assets without an override pick up the new seed value.

## Ownership is separate from attribution

Owner and LOB say *who runs it*. Attribution (Unverified, Owned, Third-party, Out of scope) says *whether it is ours
at all*. Changing one never changes the other.

## Where the values are stored

- Seed: `targets.owner`, `targets.lob`.
- Asset: `hosts.owner`, `hosts.lob` (NULL means "no override").

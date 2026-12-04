use super::*;

/// The only user transaction in this epoch was the fixed-length session compare-and-set.
/// Verify its exact native checkpoint against the signed predecessor, including unused pages.
pub(in super::super) fn verify_checkpoint(
    main: &[u8],
    parent: &HistoryChain8Record,
    fresh: &SpaceId,
) -> Result<Vec<u8>> {
    if main.len() < 512
        || main.get(..16) != Some(b"SQLite format 3\0")
        || main[18..20] != [1, 1]
        || main[24..28] != main[92..96]
    {
        return Err(invalid());
    }
    let token = fresh.as_str().as_bytes();
    let mut occurrences = main
        .windows(token.len())
        .enumerate()
        .filter(|(_, value)| *value == token)
        .map(|(index, _)| index);
    let offset = occurrences
        .next()
        .filter(|n| *n >= 100)
        .ok_or_else(invalid)?;
    if occurrences.next().is_some() {
        return Err(invalid());
    }
    let mut previous = main.to_vec();
    previous[offset..offset + token.len()].copy_from_slice(parent.session.as_str().as_bytes());
    let counter = word(&main[24..]).wrapping_sub(2).to_be_bytes();
    previous[24..28].copy_from_slice(&counter);
    previous[92..96].copy_from_slice(&counter);
    if ContentId::hash(&previous) != parent.main {
        return Err(invalid());
    }
    Ok(previous)
}

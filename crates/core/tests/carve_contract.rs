//! The carve section's contract, checked without a carver.
//!
//! The pass that finds files in free space is part of the paid component, so
//! this crate never runs it. What this crate does own is the shape it reports
//! into: three exclusive states, the counts that say how many items are in
//! each, and the rule that a file put back together from separate free runs is
//! never called whole. Those rules are checked here so a paid implementation
//! cannot quietly ship a report that breaks them.

use jx_forensics_core::report::{CarveSummary, CarvedItem};

fn item(offset: u64, complete: bool, stitched_gaps: u32, gap_bytes: u64) -> CarvedItem {
    CarvedItem {
        offset,
        kind: "jpeg".to_string(),
        size: 4096,
        clusters: 1,
        complete,
        sha256: Some("0".repeat(64)),
        extracted: None,
        stitched_gaps,
        gap_bytes,
    }
}

fn header(found: u64, complete: u64, stitched: u64) -> CarveSummary {
    CarveSummary {
        free_clusters: 128,
        free_bytes: 128 * 4096,
        bytes_scanned: 128 * 4096,
        runs_scanned: 2,
        capped: false,
        found,
        complete,
        stitched,
    }
}

#[test]
fn a_whole_item_and_a_joined_item_are_counted_apart() {
    let items = vec![
        item(0x1000, true, 0, 0),
        item(0x9000, false, 1, 25 * 4096),
        item(0x20000, false, 0, 0),
    ];
    let summary = header(3, 1, 1);
    summary
        .check(&items)
        .expect("one whole, one joined, one unfinished");
    // The interface works the third state out for itself: 3 - 1 - 1 = 1.
    assert_eq!(summary.found - summary.complete - summary.stitched, 1);
}

#[test]
fn a_joined_item_may_not_be_called_whole() {
    let items = vec![item(0x9000, true, 1, 25 * 4096)];
    let summary = header(1, 1, 1);
    let err = summary
        .check(&items)
        .expect_err("a joined item reported complete has to be refused");
    let text = err.to_string();
    assert!(
        text.contains("0x9000") && text.contains("joined across 1 gap"),
        "the refusal names the item: {text}"
    );
}

#[test]
fn the_header_has_to_match_its_own_items() {
    let items = vec![item(0x1000, true, 0, 0), item(0x9000, false, 1, 4096)];

    let too_whole = header(2, 2, 0);
    assert!(
        too_whole.check(&items).is_err(),
        "counting a joined item as whole is refused"
    );

    let too_joined = header(2, 1, 2);
    assert!(
        too_joined.check(&items).is_err(),
        "counting one item as two joined items is refused"
    );

    let wrong_total = header(3, 1, 1);
    assert!(
        wrong_total.check(&items).is_err(),
        "a header that counts signatures the report does not carry is refused"
    );
}

#[test]
fn a_gap_and_its_bytes_go_together() {
    let gap_of_no_bytes = vec![item(0x9000, false, 1, 0)];
    assert!(
        header(1, 0, 1).check(&gap_of_no_bytes).is_err(),
        "a gap with no bytes between the pieces is refused"
    );

    let bytes_with_no_gap = vec![item(0x9000, false, 0, 4096)];
    assert!(
        header(1, 0, 0).check(&bytes_with_no_gap).is_err(),
        "bytes of gap on an item that crossed none is refused"
    );
}

#[test]
fn only_a_joined_item_carries_the_joined_fields() {
    let whole = serde_json::to_string(&item(0x1000, true, 0, 0)).expect("serialises");
    assert!(
        !whole.contains("stitched_gaps") && !whole.contains("gap_bytes"),
        "a contiguous item's JSON is unchanged by the joined fields: {whole}"
    );

    let joined = serde_json::to_string(&item(0x9000, false, 2, 50 * 4096)).expect("serialises");
    assert!(
        joined.contains("\"stitched_gaps\":2") && joined.contains("\"gap_bytes\":204800"),
        "a joined item says how many gaps it crossed and how much data sits in them: {joined}"
    );

    // The header's own field is part of the contract in both editions, so a
    // consumer reads it as 0 rather than missing when nothing was joined.
    let none = serde_json::to_string(&header(1, 1, 0)).expect("serialises");
    assert!(none.contains("\"stitched\":0"), "{none}");
}

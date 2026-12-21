#[path = "support/synthetic_bundle.rs"]
mod synthetic_bundle;
#[test]
fn bundle_reader_opens_exported_records() {
    let dir = synthetic_bundle::root();
    let bundle = snoop::bundle::BundleArchive::open(&dir).expect("real exporter bundle");
    let archive = snoop::store::CaptureArchive::open(&dir).expect("bridge");
    assert!(!archive.records.is_empty());
    for r in &archive.records {
        assert!(r.request.body_ref.is_none() && r.response.body_ref.is_none());
        assert!(r.response.timing_ref.is_none());
    }
    let _ = bundle;
}

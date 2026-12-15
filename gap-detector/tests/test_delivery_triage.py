from gap_detector.suggester import suggest_rules
from test_suggester import event, report_for


def test_missing_storage_or_scheduler_confirmation_blocks_rule_drafts(tmp_path):
    report = report_for(tmp_path, event())
    identity = report['runs'][0]['event_id']
    for state in ('not_stored', 'scheduler_unverified'):
        report['delivery_verification'] = {identity:state}
        assert suggest_rules(report)['drafts'] == []
    report['delivery_verification'] = {identity:'stored_scheduler_fresh'}
    assert len(suggest_rules(report)['drafts']) == 1
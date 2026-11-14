// SPDX-License-Identifier: GPL-3.0-or-later
use way_decide_hosttests::{
    format::Model,
    infer::{self, Pacer, RunError},
    logic::*,
};
#[test]
fn actual_models_feed_the_same_decision_logic() {
    let models: [&[u8]; 4] = [
        include_bytes!("../../../models/small/oom-trained.waym"),
        include_bytes!("../../../models/small/sched-trained.waym"),
        include_bytes!("../../../models/small/placement-trained.waym"),
        include_bytes!("../../../models/small/compositor-trained.waym"),
    ];
    for (schema, bytes) in (1..=4).zip(models) {
        let model = Model::new(bytes, &mut || {}).unwrap();
        let inputs = [0, 0, 0, 0, 10, 10, 0, 0, 20, 20, 0, 0];
        let mut output = [0; 3];
        let mut pacer = Pacer::new(4096, || true);
        infer::run_rows(&model, &inputs, &mut [], &mut [], &mut output, &mut pacer).unwrap();
        let mut r = Request {
            deadline_ns: 1000,
            schema,
            version: 1,
            count: 3,
            approved: 7,
            rule_choice: 0,
            flags: 0,
            state: [[0; 4]; 32],
        };
        for (to, from) in r.state.iter_mut().zip(inputs.chunks_exact(4)) {
            to.copy_from_slice(from);
        }
        let p = proposal(&output);
        assert_eq!(p.unwrap().index, 2);
        assert_eq!(
            finish(&r, 1, Authority::Shadow, P16(1), Ok(p))
                .unwrap()
                .choice,
            0
        );
        assert_eq!(
            finish(&r, 1, Authority::Advise, P16(1), Ok(p))
                .unwrap()
                .choice,
            2
        );
        r.approved = 1;
        assert_eq!(
            finish(&r, 1, Authority::Advise, P16(1), Ok(p))
                .unwrap()
                .reason,
            Reason::Outside as u32
        );
    }
}
#[test]
fn engine_stop_never_turns_partial_scores_into_advice() {
    let model = Model::new(
        include_bytes!("../../../models/small/oom-trained.waym").as_slice(),
        &mut || {},
    )
    .unwrap();
    let mut out = [i64::MAX; 3];
    let mut pacer = Pacer::new(1, || false);
    assert_eq!(
        infer::run_rows(&model, &[1; 12], &mut [], &mut [], &mut out, &mut pacer),
        Err(RunError::Stopped)
    );
}

# EVAL-01: hand check of the frozen labels

The labels were frozen in commit 5858bd9 ("test(eval): freeze matching labels (EVAL-01)")
before either matcher was run on them. A person then checked 12 of the 60 cases (20%) against
the linked advisory pages. The 12 were chosen by `evals/handcheck_sample.py` (fixed seed
20261229; 8 panos, 4 nvd):

panos-02, panos-08, panos-12, panos-13, panos-15, panos-23, panos-31, panos-32,
nvd-02, nvd-03, nvd-06, nvd-19.

Result (2026-12-29): the reviewer replied "labels ok". 0 of 12 wrong, so the rule "recheck all
60 if 2 or more are wrong" did not apply.

Label changes after the freeze: none.

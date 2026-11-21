"""Phase pipeline: recon, map, analyze, verify, report, remediate (§4.2).

Each phase is a function over explicit inputs so it can be tested without a
scanner binary, a model, or a network. Ordering is cheap-wins-first: the file
inventory and language coverage cost nothing and are reported even when a later
phase fails.
"""

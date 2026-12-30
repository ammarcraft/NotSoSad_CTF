import sys, json
sys.path.insert(0, "/home/gulshan/.gemini/antigravity/brain/2110cc48-2737-43e3-b9f3-8c2f248978db/scratch")
import am_lib, solvers_a, solvers_b, solvers_c, solvers_d, solvers_e, solvers_f, solvers_g, solvers_h, solvers_i, solvers_j, solvers_k, solvers_l, solvers_m, solvers_n, solvers_o, solvers_p, solvers_q, solvers_r, solvers_s, solvers_t, solvers_u, solvers_v, solvers_w, solvers_x, solvers_y, solvers_z, solvers_aa, solvers_ab, solvers_ac, solvers_ad, solvers_ae, solvers_af, solvers_ag, solvers_ah, solvers_ai

def solve_article(title, desc, js):
    if title == "Mosaic of Salt: Damaged Tesserae":
        return solvers_a.solve_mosaic(js)
    if title == "Polyform Foundry":
        return solvers_a.solve_polyform(js[0]["json"])
    if title == "Rotated Bit Bus":
        return solvers_b.solve_rotated_bit_bus(js[0]["json"])
    if title == "Drift Register":
        return solvers_b.solve_drift_register(js[0]["json"])
    if title == "Overlapping Export":
        return solvers_c.solve_overlapping_export(js[0]["json"], desc)
    if title == "Fragmented Seating":
        return solvers_c.solve_fragmented_seating(js[0]["json"])
    if title == "Sable Grammar: Fractured Dialects":
        return solvers_d.solve_sable_grammar(js[0]["json"])
    if title == "Drifted Public Clocks":
        return solvers_d.solve_drifted_clocks(js[0]["json"])
    if title == "Interaction Ghost":
        return solvers_e.solve_interaction_ghost(js[0]["json"])
    if title == "Calibration Film":
        return solvers_e.solve_calibration_film(js, desc)
    if title == "Single-Pass Itinerary":
        return solvers_f.solve_itinerary(js[0]["json"])
    if title == "Circular Bloom: Repeated Islands":
        return solvers_f.solve_circular_bloom(js)
    if title == "Factory Interlock":
        return solvers_g.solve_factory_interlock(js[0]["json"])
    if title == "Congruence Matrix":
        return solvers_g.solve_congruence_matrix(js[0]["json"])
    if title == "Network Projection":
        return solvers_h.solve_network_projection(js[0]["json"])
    if title == "Signed Road Register":
        return solvers_h.solve_signed_road(js[0]["json"])
    if title == "Matching Vault":
        return solvers_i.solve_matching_vault(js)
    if title == "Column Cipher":
        return solvers_i.solve_column_cipher(js[0]["json"])
    if title == "Sequence Alignment":
        return solvers_j.solve_sequence_alignment(js[0]["json"])
    if title == "Adjacent Powers":
        return solvers_j.solve_adjacent_powers(js[0]["json"])
    if title == "Coupled Placement":
        return solvers_k.solve_coupled_placement(js[0]["json"])
    if title == "Projective Alphabet":
        return solvers_k.solve_projective_alphabet(js[0]["json"])
    if title == "Stripe Morgue":
        return solvers_l.solve_stripe_morgue(js)
    if title == "Serpentine Film":
        return solvers_l.solve_serpentine_film(js[0]["json"])
    if title == "Last Logbook: Anonymous Media":
        return solvers_m.solve_last_logbook(js)
    if title == "Unwritten Parities":
        return solvers_m.solve_unwritten_parities(js[0]["json"])
    if title == "Threefold Budget":
        return solvers_n.solve_threefold_budget(js[0]["json"])
    if title == "Split Codeword":
        return solvers_n.solve_split_codeword(js[0]["json"])
    if title == "Subset Transcript":
        return solvers_o.solve_subset_transcript(js[0]["json"])
    if title == "Scarred Inscription":
        return solvers_o.solve_scarred_inscription(js[0]["json"])
    if title == "Prism Matrix":
        return solvers_p.solve_prism_matrix(js)
    if title == "Sealed Cargo":
        return solvers_p.solve_sealed_cargo(js[0]["json"])
    if title == "Circular Multiplication":
        return solvers_q.solve_circular_mult(js[0]["json"])
    if title == "Archive of Echoes: Broken Directory":
        return solvers_q.solve_archive_echoes(js)
    if title == "Copper Ledger: Split Settlement":
        return solvers_r.solve_copper_ledger(js)
    if title == "Trajectory Forge":
        return solvers_r.solve_trajectory_forge(js[0]["json"])
    if title == "Numbered Shares":
        return solvers_s.solve_numbered_shares(js[0]["json"])
    if title == "Relative Datum":
        return solvers_s.solve_relative_datum(js)
    if title == "Residue Mirror":
        return solvers_t.solve_residue_mirror(js[0]["json"])
    if title == "Erased Stripes":
        return solvers_t.solve_erased_stripes(js, desc)
    if title == "Projection Calc":
        return solvers_u.solve_projection_calc(js[0]["json"])
    if title == "Weighted Syntax":
        return solvers_u.solve_weighted_syntax(js[0]["json"])
    if title == "Differential Stream":
        return solvers_v.solve_differential_stream(js, desc)
    if title == "Transposed Bitplanes":
        return solvers_v.solve_transposed_bitplanes(js, desc)
    if title == "Meridian Ash: Broken Datum":
        return solvers_w.solve_meridian_ash(js)
    if title == "Latent Channel":
        return solvers_w.solve_latent_channel(js[0]["json"])
    if title == "Mutual Preference":
        return solvers_x.solve_mutual_preference(js[0]["json"])
    if title == "Perspective Survey":
        return solvers_x.solve_perspective_survey(js[0]["json"])
    if title == "Phase Mesh":
        return solvers_y.solve_phase_mesh(js[0]["json"])
    if title == "Root Register":
        return solvers_y.solve_root_register(js[0]["json"])
    if title == "Twofold Inventory":
        return solvers_z.solve_twofold_inventory(js[0]["json"])
    if title == "Cipher Cages":
        return solvers_z.solve_cipher_cages(js[0]["json"])
    if title == "Cold Constellation: Twin Plates":
        return solvers_aa.solve_cold_constellation(js)
    if title == "Anonymous Scans":
        return solvers_aa.solve_anonymous_scans(js[0]["json"])
    if title == "Lane Permutation":
        return solvers_ab.solve_lane_permutation(js, desc)
    if title == "Mixed Radix":
        return solvers_ab.solve_mixed_radix(js[0]["json"])
    if title == "Reordered Alphabet":
        return solvers_ac.solve_reordered_alphabet(js, desc)
    if title == "Reservoir Relay":
        return solvers_ac.solve_reservoir_relay(js[0]["json"])
    if title == "Ghost Instrument: Coupled Sensors":
        return solvers_ad.solve_ghost_instrument(js)
    if title == "Affine Transport":
        return solvers_ad.solve_affine_transport(js, desc)
    if title == "Hidden Dendrite":
        return solvers_ae.solve_hidden_dendrite(js[0]["json"])
    if title == "Balanced Severance":
        return solvers_ae.solve_balanced_severance(js[0]["json"])
    if title == "Blackout Timetable":
        return solvers_af.solve_blackout_timetable(js)
    if title == "Violet Transit: Curfew Network":
        return solvers_af.solve_violet_transit(js[0]["json"])
    if title == "Red Dispatch: Shared Rig":
        return solvers_ag.solve_red_dispatch(js[0]["json"])
    if title == "Composite Register":
        return solvers_ag.solve_composite_register(js[0]["json"])
    if title == "Ivory Mosaic: Missing Runs":
        return solvers_ah.solve_ivory_mosaic(js[0]["json"])
    if title == "Causal Order":
        return solvers_ah.solve_causal_order(js[0]["json"])
    if title == "Unglossed Register":
        return solvers_ai.solve_unglossed_register(js)
    if title == "Fracture Plane":
        return solvers_ai.solve_fracture_plane(js[0]["json"])
    return None

def run():
    st = am_lib.load_state()
    start = max(int(k) for k in st["answers"]) + 1
    for seq in range(start, 62):
        html = am_lib.get_chunk(seq)
        if seq == 61:
            print("=== TERMINAL CHUNK 61 ===")
            print(html)
            return
        arts = am_lib.parse_articles(html)
        if not arts:
            print(f"Chunk {seq}: no articles found! raw head: {html[:500]}")
            return
        answers = []
        missing = []
        for i, (t, desc, js) in enumerate(arts):
            res = solve_article(t, desc, js)
            if res is None:
                missing.append((i, t, desc, js))
            else:
                answers.append(res)
        if missing:
            print(f"\n[STOP at chunk {seq}] Unknown article(s):")
            for i, t, desc, js in missing:
                print(f"\n=== [{i}] {t} ===")
                print(desc)
                for item in js[:2]:
                    if "json" in item:
                        j = item["json"]
                        if isinstance(j, dict):
                            print(f"  json {item['name']} keys={list(j.keys())}")
                            for k, v in j.items():
                                print(f"    {k}: {str(v)[:200]}")
                        else:
                            print(f"  json {item['name']} list len={len(j)} sample={str(j[:2])[:200]}")
                    else:
                        print(f"  bin {item['name']} b64len={len(item.get('base64',''))}")
            return
        am_lib.record_answer(seq, "\n".join(answers))

if __name__ == "__main__":
    run()

import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases

/// The lease request and approval that travel between the Mac service and the iPhone. The fixed
/// values were produced outside Swift, with Python and OpenSSL (`apps/service/scripts/fake-phone.py`
/// made the key and the approval), so they check the format against a second implementation.
enum LeaseChecks {
    static let fingerprint = "SHA256:Kc2KTQtnsJ2PIobDGM/Pvy1NZK9sRKn1cFGObV5FhwQ"
    /// The agent SSH key's fingerprint in the sample.
    static let keyFingerprint = "SHA256:IB4nt7NMKvgyR8cucFH5i5G7dA8GodK5KRRnbAninhw"
    static let line =
        "relocker-lease-request:eyJ2IjoyLCJub25jZSI6IkFBRUNBd1FGQmdjSUNRb0xEQTBPRHciLCJtYWMiOiJNYWMgbWluaSIsInJlcG9zaXRvcmllcyI6WyJvY3RvL2FwcCIsIm9jdG8vc2l0ZSJdLCJob3N0cyI6W3sibmFtZSI6InZwcyIsImZpbmdlcnByaW50IjoiU0hBMjU2OktjMktUUXRuc0oyUElvYkRHTS9QdnkxTlpLOXNSS24xY0ZHT2JWNUZod1EiLCJ1c2VyIjoiZGVwbG95Iiwia2V5IjoiU0hBMjU2OklCNG50N05NS3ZneVI4Y3VjRkg1aTVHN2RBOEdvZEs1S1JSbmJBbmluaHcifV0sImlzc3VlZCI6MTc5NjM0MjQwMCwidW50aWwiOjE3OTY0Mjg4MDAsIndhcm5pbmdzIjpbIm9jdG8vc2l0ZSBpcyBwdWJsaWMiXX0"
    static let message =
        "72656c6f636b65722d6c656173652d617070726f76616c2d763300e584b5baa9df5e2b14cba96be66e8a05ea62853ab00a9034dc8c2e1439c7a9102fedf092ce2a5b0214426a4c936351970bd9ba1ed3c0711204c5904323d872cc"
    static let approvalLine =
        "relocker-lease-approval:AAECAwQFBgcICQoLDA0OD7is8ZPqbglwryytvRlq74Fe-h5keui6-QiW4i4d2xLOXnL66xfdiIhKswDgJZorZGJOs0sLIJoHLtOXTPoL3SlIhuR7Xsk2fx2rJeP3Pxit5VDgOntaQ9e-Zhc_nzxY2phmICZu5k3P_FtE_rRsKQrrYy86QDecC2IbMbJTrcmFA_lhUMo-QdJYzLx_zgDSGG1ke9HdOdERt4bgRNWeCS-vhP2optft-rnnYLeJ_GyeDQLz4yhXkgN2C9aeMPMmW5HCTYhBUEcq87fZGCfqSEZs2E_dQCh1CSelr76WoEYzuqscYXxZq08qAmVMiX4oCwF-QOlSuDQr9aOX4mPdf1mor3KvuWEpylC7bLRTVkA_huUs4LXS1Q05_PsRKkK_vt6uPjLsDMCzk5k-v9wc0VdV7tm4hkIggiIn1Ana9niN7dlQm2UiVpHU0_fqHFVX8KXjM8Sf54G24civZyCHDXMB-FMT0MlNHyDeY8OiYq1meBQvlpRLVO4jVMbk6cogO8Tr7kj9Btu_x7ZrHdhtk8hvH28esDcw18XCjHxXsDRXG6-WoScbZ_Kkf_V_2pN8ncXAzJTPtHq2yWKM5xKOnyqfh-iBnIS3ypfVa2U1zF8huojajreKZVixPFQCH0UEgv5dH8TqBHXj2xiVcFoSwcO-PCE9rUmDeJjTqeXjGvX9S1cPYLmMMa5lfMHetF1jctf2UbiC1hSnrsL4ovQ2fA2aNMcGxZqF8bwZYOPfgO7ei4yQd5GAh1c2uEBVSxBioxazBOUD_hl6RMpbI75T9A7Ijv5Q1vGep_0K2od6YFs_6wZo59A-3OUG4eGJwx5P2BmaMlIgPP2fdXU54TyVeG2tBFzJ7lfL0DEEG7ShZHMYYo_-Z_VpscgrFOuLmN7AY4qbS_0VoVqHpZJa6NcHrZ0981XsDNxiQDYOxwHPXkXzvZFajRTS11UYOGwy5iGFPkITzRNFqZzJGnrMFP-k6abdqYchpy_6o-RhoH-MDwyG3paOsv2oEcUJ-QDO7vWe_9f54tmskz1djwTn1pfdkI3ZttrBSld2Nnjqsx8Xe1HZmha23OQmzAcLQfog87PBMptVBSt72oHj69SL_mFORzSR4Yj8aSeUsTxhtMRhHAao_m_YUUaBL0jBZsmS9sOZS6j26N1PzGr0OR69K_K-zKrfVgqNriV0WOIkMdN9cq2gFlELkuwzBvcxVCTLjmUabgL88Nb7mybSns7jdOqO7AaUfTaylKGJPjXkmyQzruqOjP-QYiJMrDhL8dmoTCmzKiXIfxXsyic7J-v0sDq3wYJfobes9IeCIzjTDpYwQV0djiVMRZ_VPno2UxBJXZYZ2Etl-lZeSoE6Ftf6d-PexCu7A56bAwQXjFR0n8Z96LusqKnlns_rajalznp04_WiOFOlgSDxwzgpg07eaVSeS-M5wxc3121Bp2o6TgDrztEPmzErI2r22x4rfUw-A-XzpFO_muPEowhnG5Hm0OnyhB62VTYAwJWswRdUnof-1JjCVMYxEB1vcLi-pjyy0XgF9qbTlzkSdcpPfElpYLyZd8QnOzTT2zkyHJjNrXrzzanaPCCEskjoWf0henwzsUmW3gZOrBwx6B9W37W0KfwQbWNapecO0tpJqaibXJ9a-4AjOl1zEjkHwZJP9hnflIk5Sep0BN_QJFRhh0SAHxfxEnjM69WVvWGtiZCVDWgQ0WB3C7GPiQUYMCSepjXZpMCwYlUYNKZfFd-d66DDw2-MnIBrTLCCm3OXMJ74FgVSbq4SGYBqcGnvtAAxMoR89aRurvHShzJo9gaC73Yma1G6pFGPrxw-EEMSFofikBdCUjko5XL1DUqV3lREBVGkdk0oN8Vha62PLWgiZxm087-NO70advja_CfQA19hVLh6wiF1q1Mc1uWLXE8JjnZQY07gzOub-q_XR2bBI9qbycW6H79jOlsTJNkbMUK53-yAnCNakuCx0C8j4-LseJSIRRzJ2Y7H4Gy10A5tGQA4coIEu0MeO9-tg3w21ZkmkZtqrE8mK6Fy_9DvGCnxaYaRHj73h0GrGPEQ_FGGdUkIu1tQdwsXJxn6R134cTBQGa9m8wkEAjKzDhcItb8S6WiF-3UXo-Eod3GLdRNnUnw4CaiwvvaYz1OXVf15YyKU58xFKLHH_kho8DLx_StYJ_2_V3AYnMMxNHzKQ9xUXu-j448uhUTYulGp3YF10oKhdaSL9ZWgoUC9Qgku0ZG1Uoo2yMbyE4j1ZDzyE4iZ2qrVvHnud4KjjhUEHjIGRrAWmUQ1y1w86vypWLOKBcCkcNlWe3oj3nrnHOHWibhFiYKX-t24985obxsDlGkGgDk8KbxDfDJ15v5zlcTxQV12k2bdkmxKPsgUqYFYk8JBOuc7tLsz2cRaOUiXSw6-8RdTVI1fgwiDJR95_0xngdguZfyeOHs0oFWy6hEvdhHtEFTay9O0T0wpjD98_dgVIxmTMtCdclNI3MT7XLPcJk-JRywWEFUB57UCguxIcV-AoIQBRcuUTUb_Ltk8Ue4et_jn-GtzFC8QR2zJpAr46PWNlsBP5XohZaC3F1rxJ61tsoFUl-UtvWPivm6MIUBVOqcWcjRsA0HtcEk6K68YimRHFKgVBt8r24LdoIBddw7xR8sT_Izy2Yds4URsrRSZkJkfkhVKhYDxetbJWMEkIFCkikwd234DR3GaLIDKVcxzgqMUUCtXJAR6n-YuFdFeQFFq__R8awbsbD5er8L0ZDe_-V-JtfnyqcsFKPqTrROAwtxEHgdRZhOkxXnQwi-uLDlU377BQ9fEynKVlphb57Jk_Fjs-01Mt8VIm5jQt_y5hAs2bGwdkXWmJcq2hS75WnhsNY-nofjDrUbcNBjrmMp_1jUt3sWDLe3XQZ93OxKtJixfzjdzWJOWQyXuPoxDOru6XXaVLfpPrF07sBUQchbtG0fDlUE8QZdBzCe6EqzjNWXOke1z5Tvyz0wX1RC1b0NfHYD48GIa2kGrTUXRQpuoV4SmRtqmxocqOCIPTnbdBwTtp8tQfRi4vba8oJXmMl-vtvhx1BPVrRwNMaXmmnLVuxbNX8Dy_VSE03qB5JpUNRE1SVDedVbqOtv8TfwJnJZ8MUxyhNCkmAx_2IQT5S9q0kRQ2EHNg_e4nvDSW3yhwwkHUk2OKHAHdYgF7H5zMJesBDMTaN9I9jg0OthaqqWhu7Ncejl3d9T8X8JbggqTh1Nj1kL9oZOCWax5UGGg8EGBDJOFQb32ThYvDFy8Gd1_Xps4jfWXhTuIa2rmoijtEQISE-9DAA8jQMD5JP9ACdk8UtGYEp0FTUIDWtZmdIrcISpnmSBHLcHtMDoCTV2_ldrg8MrXHx5H8EUphKTHZr4R9qhqkRiXV-pzKIoFtwjBceAffQ1sc5QHYZ_H_Yev7xcNafH0P9-ZMk18UNDZy8iWj7bDRQk2_GBr4Ot_laW803d4Sh0EF53P5OiYuApuFS2sNd7AL7ikNAQqAOYt4WSBZctbfjdSHyQNmP6I59Ss3ijYczx5LRrMcsvl1QSSt0g4OAymz6QOFRHYonEjTTATaPiyFSRUG45_DAHWKKT1D_KVjbx2Qsh4JxvB9CkfOyk0w6_4F1Ryytj9-f2dKKxcPrwL2I2Lu-hSLZmqLdkyMYCD9Vyf5T9z7YGYWAfvjBTnApbxxQMesXaZBb5ez2K7DmFu3vzdhTPt2v_sFgRZ2E_QfuUgHMPE2Kbf2gxg6UBORbC8fJpgUtFFTliJh1MSp6uGbY6L0i6wYderKb1rjgP3ELSg4uQ6hO-97uciEhhtsAo_-ar1pFXtjQzsi_LktdEVnJvBKxGejV73nRCKyiIqaJeCIA733tum6cV3RVrl7FU5ofGs09AkKJZCMkQPB-oxCof8Ld1zQ7fJzeXmvCcT_W1DrHML4PVvJewqO1iShq1bpH2ZHQekHHmPIv9Ng8k7Bx0NZ7YjobRLLSyPcIWEbWdxD6gwXZn-fh5tQL_TFwfSaL4NW8NCin-fwMDABsCZJRSTQd_xXrCAjfkoL9D8XZd8uwn-pR_6_20WXzGEyFEQjWRMbCzt21MRmqeVDRO6i2s7nUi2rzallEbhvby21UaJIIw-jAPyzm2xAoAYOKo1KCLqqxTn_-Gs-yBso2kiF4xtlZJxNWTksYHDEmBsrLRB6E4Dr4B-MpaFe4JMeXiWZrvykeDpEHK6HvQfcQSCZxt3_ZrkzB9xvw6mtZ1-LlC_11AuatPFI7eGWfPr-hx8KC7FZL0vCqZvi5hfcMwnrfcnJgFxG2dslLReZWi8YpRrIbga-Zkgj6O0VUbjveUm3vuhefGZu_GXkRk28DMSMmEKWJr6AVsF4PRP7jlNk-XJsVKezWoniRRVv9nqdo_gwCg-SN7tAuyibFoHya2n_OgKDuIQ9EYw_TUfqOIYw9aFhqjUqOy_DwEfL2vf4EsamrcDu24QPJ-By704JH_PaGgAmGbW0JhpA4kJwQ1hCdRJPttLeb8lvXHh4uKyBQJVCTvMEH7rJSTiEAA85Jl2mI0VLq_ML6artLqIXFlhzZ9GtFDFrlX3xJEgoqUD2-HbXFXlAJFgEAQWYVEtSgtPwigJ-K0PDr7MYAoYAdDcz7X8wZOA8lDd_AuXOc8_fpKtouZfX0sOqmw978Ojj5XG6NMoGMIkKGiBwfjwYdEuugKOcrSXTgE95wyATGUfg96WfCE8b841V7-B7XFXyKM87O0F0Aii2gdB663un7AHm7tuH4Uf7U_9LsLojuP7pcYpav6i-MhVQSAD_0ziC5KYe_jObG39hpdW7rKbLddeJ1FJE_hVOZ2wM4smLff8hCtFQP9B1y7suwgNp9iidpxEOOQlT6z6ffOBui6sd4o6YQtRo5ajJ9ZVExK9S7XqB6QYAuByqihpV1kDtXraP8ubDlzrHrk0TTPVdg4f6Pn_rHfkotlp55HZpuPiMGnSB1mRwK6yxAZRz7qf7qcb2V4Xq5RYMuu2Sngz8q4sg9w7pi2G6uOVtuXgNNjztlwNa4RBxVcjXCgTA1-L6tvwPGXTzAZnd6cD7D0AGd4qNWVeIaghHBzoHiek_B6oxmChH0JOL9BhRdotS-461WRBvi350R-Cq_9KHR9xbGnwEkfC7BrsdhEHMVu6lspboPJ3Msji88qUpaIjaFs0Mtciaoq4hxzH0jz4qW8xRSdetSVRB6Ah3EaCOjZGB6-MEr4OvRsmF-tj0S8h9Pao1Aouo8C-dSHflONcpjwFWEbRxayIEKHK5BVDHaE0nOX79t1-OF1MVBNzfDY_GMD96cu9VOrPk-Aq_aSFYXC8joj6JVPCtfhdH-PVV3uL4wAvTTQMPjpsZhIDw7vnPqDisWoPsi6Qd70btJZJTlcqyIYeCJSwsHQcvk5a5XXKLiacW1xgFlP1XK4qE4Cf3wrmII1iIgsP-toO5w2gzMCH3lc7JW4RkzmnKVulEp0SXC5rRoOkAdoFk8Hy50WvZbN-HyV0CLiuO3LfLg9bkXJDCKN0RDZjuUTi47_ELmJ7BivicDMTeUtGN8gaJRH_o_apVY2FIIK9BkpvVigo44MSa2tpQGk5KRAwkxy3IXwpRoc7ta71NBMtgvTuzIr8sXU30pJW821axf2PKPGlMjt8lNKjXkb0QGsy98tvtjM2Sdkp8vGRedQfq7RD5vu5sTxs6Wt5lDzYDy39ErFkOgWlyt43j0GZGHLEREUPmJOeGrYzIQzq_dqxUKZFbZevTTj3Qji0GV3WPlbfPx3apIqxoOQs7qjBwpvUucaOvVobyRutrHFjsBQ90Tz0gexaml3cHyKGieKinGorIFJrx2gARw0wzuFSN-t_g0GaFrw2SO7ibqbV_f-o-ahFcjoDlBWg5qXmj1Pg7vIeuMjfhH5g8iy8hfTTutF6dFZ-zZO64RuZ8um_BlzpB7Jr1_5vLtmeYh3kx3Ir35G-2M0yZyczkpo5dS3dfBBSgySBJs4wWOzWOwQvr6p8hsV7yP5uolP_ZHrEhFNcqNYsvYo6pJ_MhxwWK0_bs6MYy_RMBOY6en7JphEAdLqanDYqBOueSBww9H6vQMusT4AUNUORka-wxOLpS8w3-QMFbW97wub_Aj1ddJSWpqrN1OqDws7R4PsMEUBganB6jqyw2wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAwkLDRUgJjE"
    static let phoneLine =
        "relocker-phone-key:5weSM2fucFgR6CUxLK0LmqKqx32twO-iliLHG_dQWjoUvlSN9o4SPHdAow-VOxBS3MzHLONV7Y0LwjwrGKpaNbfKR7Iipfb-cql85TNHEPhqVergk4kQNLmBgnUwvK6XBEuXvShkt2QbkYv-3WisImdCGR4qH1vHabMXpNCf-xh-SSeSCfkV9Na0rZeY9Dufnt7SMw-URELV2J6_Icp3AuukgD_O5ExsC-FrD8OoL6K09tjb4KGj1d0bs3RfEm56W_yd_k5ExkmBd8nDG3lTcKJZuLXQAKRunMqMq6hOnUFa6HZRw-xie3fusI1Kppe36y6_2hXoUEywfArkPB5RlTCxSJROI2TmJvJJb5QHFnS1Tn8M5jiEtkeWDtqRFOWifLG5QZScWzpu830et0AO4pXXkzAYI496OzUolZEWqhE90RTqmuwrXOYfS7LNB0QSKpi1XsPePdY0kARFs3GlxiAXmilbfo-Lzgx-7jToGFwQOBKd9YgcXm2lg672fR60HLPJfjRuXya4_rtkvRpp0L8Qw-g_tJhk1vFTMZr37l8pqyoJZto1gW22FaxlIncCBe19D1kmMmtZ8lRDEaDSDhL2IUf9_a2RJml5skWugKw_uUx4FLxYkXkbHrJ_982bGBzvrDggDOzWw0QWuoIVt1cxyEQLZL0kiJrVdfQnEkFSlc5wU1jIbpg2z2tO_ZgV2orRm_hwK2nqnej-lOsNzd06Nqq8V_JEETtkbrSLMRza6VOZO-Tb92ZL8ZomKeVb8R0QujUqsNF4UvqUCPcVsDVQdiJkgc9mWmH38Uq6mn1w-Yu4Z8oZNv6NNxEigtOJvsKwkzkVpkYLe8GadJlR7vNxZa7dU6-dqsmbHBkwJbl7u3KzrL3oeWCLsmrAmXBMXIkoMsm0bM4c9KEqyOF4j-EYhTC77CUTGhLVF512f2WoKrAGgdqRmm0gcESbCq-UABf_OmHoed0Zouyn8GEzJgwG8ykAAeCEIcynCz5Ej42cFJGrRfVQ6iSZIzGDrCSEjCuvY5zeIQWI4Zw54K04YsQNrRZAsk3TpPf-8CxldvAIT66SLQ9phRbGjZNZiN1zdXqYaNQI8SFa_ETViuK9uPd3-ZpLq1KSJw6HSA8r2eaMlH7pagMJP-sbl--Q98UnSQlI8O891bYCfnClFncNiK0KuNsplSkY2Y0h8Ua78I7ozlpJKxzuTTddW-dNW6ifhHpSX2LtGk5BKjNEZITPbK2oLMjV45WgvsE9EEX3QCMQHyYX9g4lgDnIb8ZgYxP4GDPOJ_TKmyhjUJaYYoQ8j-28SE5BNFvMSxecFo4p3qtPW6UzvT3NUeKq67yzTwLS2z8MQC51DmtKGWEKD3DIuV1lIAi4X1RrEdNmEbPxV0yob3KholtYNG-TgAvyLa-ElidgJMq1XPP51jxd5qSNN62EXyKOunitLhySqnjWBKo7d4wH7SzP_vgUo_19gpR2JZTEtoz8HCfstxaqjngybIT6M_JUOccc1GcA3KNJNcZ5bzoTrC5k2jr8GGZZddsjPFfmymIehRESEnaEJ1XNbCwxR5t8ljLQheSL55fHnwWSyv08y4SFlCKJxJyoFG6HoWomWKQQaD7Ssx7DJGPcHiWvwu_TnKT4KFo72_yH7fes51pytb-5z30O1SDlljnSaNAbwqw49M_PejdfRo90c8tXTLNRtxw_oHJGq_nA30a00-o5bAeln-eOHJLP435rUlctc_RiwC4_ILHx1WNeovRCQTBpnXQl6OFjgxcriVoBUnAVTCDZJsebqpDpRkazOHRexXfviadh-HaC0-7ea3NnzW_KceDlGEVfOQqiGeppTZfNXrWwPOKDKRk9i_zfUK8GfnTmVOs78hHWK_DFnTBqAdDAI5Ce4GYodfJq6kcw_i4OhefGNuyAHgTKuSWQBlt0yttkTtz51NslgUSUgRqfSdWpdxdJ5u3Ft41rWGOuO0rNeuqu50ULDTOegcu_fzkcv4OruyVc6POPbw3GNqzrEB3k1g94HB23R6TVXvyv-SgSbokY69_aiwzLV-wFgaIZZJ0A2iM77hRCecP55npZ_uh6y4uJ7V3SJT4ceF0I-uWLc3fKEwmKcY_1F6rckGlpFAW6dMLEfpiad8oqtFYQqeb5HAoHUx7Xizv0Z-WPx6bVuistMVxnyydA-QXUKp6eIxBI_boCdlSR6oeVER95bKujvyXx1U93tCTjEJqvurEwnJZk8Ez1NvsxO7Fu5m7OTFfkFyrrBWAp7K1kbIEjM01FvjVsavsLE-whh0f6dcIwLubsyRz8Hq1POxTs8cYCWH-Ys0zBfb4byHBfWaqVGjRkAdYI7Cq9qLQZZbBdhedjozBQKHxc2LITEyCE2xWvHa8UNiJVTJk3hOEcEUOXJ8Oc_ygaWDWhHNwJzh1sr0hL1AfXeZNMTGsGKVcq1Iaw1wyDnTzfmw6k3oGBWJDZDxjqxvsisdH1MrV-ZV-7zzb_0TsakdfMODVbCzgOvWYmyFs6jvUYaQomlYEHwgYcHKIIiAjY_RtA0nfQI48kBbDJlYRhD_jSei6kdyuzNy_Dr3w989OXsE9EUw6Zvu2lS1Vc1s_Wx7yZFt679EAKNR61c9QP97tnbEGXg30QKmBFSISrW-PQfnaR6r_0KPZRxYTxFjeUI1Uqx2egEoV1jdwwpjc507C1PW88MQLCxcVuhQQjOT0aujvGZGu1JYE-LvDioTnwpusYd9Un0ypPdwqI__YXdIOEenNYE2TAaQwQ7Wjm3cE6FuNNPpnx_VPs9ArR6J2J7xoIG5YQsu2cW4BYLNQc4-edWk0-UPVfepygOyeg05ZbjLPrFzl2NwUOaXrSTT738xS1TeXWEnm_yq2DYc2zpHNpXHvO1dmnM_p4Idvrlsfnv9x9u-UoSULp3vsng4TEmL6mj-HzxcuupRxQHj-NOcdt4b1YBqJ4G7z2StTRK0cebE5dU6Kr9KmonLwAKSfoBdRPHLQXepUBY6czBPm5X-KpeO3gx_ZSU0VrGHXwMZFmLNVEeIVd_iJUgJGzE-4ZYA6mKCqetA6jrH0j1VX9cA0mBBQWnVIfi1oM9c_oNm7zvtqm9C6NY3tTl9SKtAPbTCj-IQcooOLM5XlZYbhCziUXlS89_OYDiPAs1DA_1M9I8x3kCUj75OleVFaUi1bsfTJiLycok9z48sQ-pKGBjmozO7aOVSOhPGFgsyV7zxyLXHD6duHGkHTzN_JcborZawQpeQvqv6yZY8Xa34f7kvxL37cGeJ438Qa_kyjnMWQDIXpzIcf1fNfJcz-dYfRTsBlv2HUDq8Kn8_qQ-5cp0LerEiCIOnGROsY4FSW9ohXxtjmpL8XLTiGn9HoQWfuBwT8JbaD81aTRvV2wTyi0hkgDzUaqLXjxfNbFzsuCfXSAFeNvKCsGN4STjWDyKPlnYlSt3qi6SOxF1LAhylq3f9__fR_1KXdg"

    /// The key that `phoneLine` carries.
    static func phoneKey() throws -> Bytes {
        try Encoding.fromBase64URL(String(phoneLine.dropFirst(PhoneApprovalKey.linePrefix.count)))
    }

    static func unhex(_ text: String) -> Bytes {
        let digits = Array(text.utf8)
        return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(decoding: digits[$0..<$0 + 2], as: UTF8.self), radix: 16)! }
    }

    static func sample(
        repositories: [String] = ["octo/site", "octo/app"], hosts: [LeaseRequest.Host] = [host()],
        issued: Int = 1_796_342_400, length: Int = 86_400, nonce: Bytes = Array(0..<16)
    ) throws -> LeaseRequest {
        try LeaseRequest(nonce: nonce, mac: "Mac mini", repositories: repositories, hosts: hosts, issued: issued, until: issued + length, warnings: ["octo/site is public"])
    }

    static func host(name: String = "vps", fingerprint: String = fingerprint, user: String = "deploy", key: String = keyFingerprint) -> LeaseRequest.Host {
        LeaseRequest.Host(name: name, fingerprint: fingerprint, user: user, key: key)
    }

    /// Wraps arbitrary JSON as a request line, to test what the parser refuses.
    static func lineFor(_ json: String) -> String {
        LeaseRequest.linePrefix + Encoding.base64URL(Encoding.utf8(json))
    }

    static func run(_ run: CheckRun) {
        run.check("lease request: one spelling, matching the outside vector") {
            let request = try sample()
            try expectEqual(request.repositories, ["octo/app", "octo/site"], "sorted")
            try expectEqual(request.line, line)
            try expectEqual(try LeaseRequest.parse(line: "  \(line)\n"), request, "parse, with pasted white space")
            try expectEqual(Encoding.hex(LeaseApproval.message(for: request)), message)
        }

        run.check("lease request: refuses anything out of range or spelled another way") {
            try expectThrows("nothing to lease") { _ = try sample(repositories: [], hosts: []) }
            try expectThrows("longer than 7 days") { _ = try sample(length: 7 * 86_400 + 1) }
            _ = try sample(length: 7 * 86_400)
            try expectThrows("ends before it starts") { _ = try sample(length: 0) }
            try expectThrows("a short number") { _ = try sample(nonce: [1, 2, 3]) }
            for bad in ["octo", "octo/app/x", "/app", "octo/", "octo/a b", "octo/..", "octo/app\n", "ócto/app"] {
                try expectThrows("repository \(bad)") { _ = try sample(repositories: [bad]) }
            }
            try expectThrows("a repository twice") { _ = try sample(repositories: ["octo/app", "octo/app"]) }
            try expectThrows("the same way in twice") { _ = try sample(hosts: [host(), host(name: "other")]) }
            // Two accounts on one server are two ways in, each named on its own.
            let both = try sample(hosts: [host(user: "deploy"), host(user: "admin")])
            try expectEqual(both.hosts.map(\.user), ["admin", "deploy"], "sorted by server, then account")
            for name in ["", " vps", "vps\u{202E}moc.elpmaxe", "a\nb", "a\u{200B}b", String(repeating: "x", count: 65)] {
                try expectThrows("server name \(name.debugDescription)") { _ = try sample(hosts: [host(name: name)]) }
            }
            for print in ["SHA256:short", "MD5:" + String(repeating: "a", count: 43), fingerprint + "=", String(fingerprint.dropLast()) + "-"] {
                try expectThrows("fingerprint \(print)") { _ = try sample(hosts: [host(fingerprint: print)]) }
                try expectThrows("agent key \(print)") { _ = try sample(hosts: [host(key: print)]) }
            }
            for user in ["", "-deploy", "de ploy", "root\n", "dëploy", "a@b", String(repeating: "u", count: 65)] {
                try expectThrows("account \(user.debugDescription)") { _ = try sample(hosts: [host(user: user)]) }
            }
            try expectThrows("a warning with a line break") {
                _ = try LeaseRequest(nonce: Array(0..<16), mac: "Mac", repositories: ["a/b"], hosts: [], issued: 1, until: 2, warnings: ["fine\nApproved"])
            }

            let good = String(decoding: try sample().bytes, as: UTF8.self)
            try expectEqual(try LeaseRequest.parse(line: lineFor(good)), try sample(), "the canonical spelling")
            let variants: [(String, String)] = [
                ("white space", good.replacingOccurrences(of: ",\"mac\"", with: ", \"mac\"")),
                ("another order", good.replacingOccurrences(of: "\"repositories\":[\"octo/app\",\"octo/site\"]", with: "\"repositories\":[\"octo/site\",\"octo/app\"]")),
                ("a repeated field", String(good.dropLast()) + ",\"until\":1796428800}"),
                ("an extra field", String(good.dropLast()) + ",\"note\":\"hi\"}"),
                ("a newer version", good.replacingOccurrences(of: "\"v\":2", with: "\"v\":3")),
                ("the version before accounts and keys", good.replacingOccurrences(of: "\"v\":2", with: "\"v\":1")),
                ("a host without its account", good.replacingOccurrences(of: ",\"user\":\"deploy\"", with: "")),
                ("a host without its key", good.replacingOccurrences(of: ",\"key\":\"\(keyFingerprint)\"", with: "")),
                ("a number spelled differently", good.replacingOccurrences(of: "1796342400", with: "1.7963424e9")),
                ("an escaped letter", good.replacingOccurrences(of: "Mac mini", with: "\\u004dac mini")),
                ("a host with an extra field", good.replacingOccurrences(of: "\"name\":\"vps\",", with: "\"name\":\"vps\",\"port\":22,")),
                ("not an object", "[1]"),
                ("cut off", String(good.dropLast(10)))
            ]
            for (label, json) in variants {
                try expectThrows(label) { _ = try LeaseRequest.parse(line: lineFor(json)) }
            }
            try expectThrows("a version that never existed") { _ = try LeaseRequest.parse(line: lineFor(good.replacingOccurrences(of: "\"v\":2", with: "\"v\":0"))) }
            do {
                _ = try LeaseRequest.parse(line: lineFor(good.replacingOccurrences(of: "\"v\":2", with: "\"v\":1")))
                throw CheckFailure(description: "a request from before accounts and keys was read")
            } catch let error as LeaseFormatError {
                try expect(error.description.contains("older Relocker on the Mac"), "an older request says to update the Mac")
            }
            try expectThrows("the wrong kind of line") { _ = try LeaseRequest.parse(line: approvalLine) }
            try expectThrows("not base64") { _ = try LeaseRequest.parse(line: LeaseRequest.linePrefix + "!!!") }
        }

        run.check("lease lines are found in pasted text, and names can't hide anything") {
            // Copying from a chat brings words along. One line is found; two are refused.
            let request = try sample()
            try expectEqual(try LeaseRequest.parse(line: "Here is the request:\n\n\(line)\n\nPaste it into Relocker OTP."), request)
            try expectEqual(try LeaseRequest.parse(line: "`\(line)`."), request, "wrapped in punctuation")
            try expectThrows("two requests") { _ = try LeaseRequest.parse(line: line + " " + line) }
            try expectEqual(try LeaseApproval.parse(line: "Approval: \(approvalLine)").line, approvalLine)
            if ApprovalSignature.isSupported {
                try expectEqual(try PhoneApprovalKey.parse(line: "relocker phone add \(phoneLine)"), try phoneKey())
            }
            do {
                _ = try LeaseRequest.parse(line: "hello")
                throw CheckFailure(description: "words with no line in them were read as a request")
            } catch let error as LeaseFormatError {
                try expectEqual(error.localizedDescription, "This isn't a lease request from Relocker.")
            }

            // A fingerprint has one spelling: the last character can only be one of sixteen.
            let respelled = String(fingerprint.dropLast()) + "R"
            try expect(fingerprint.hasSuffix("Q"), "the sample fingerprint ends in Q")
            try expectThrows("a second spelling of the same host key") { _ = try sample(hosts: [host(fingerprint: respelled)]) }
            // Names made of characters that draw nothing, or of spaces that aren't the plain one.
            for name in ["\u{3164}", "vps\u{115F}", "\u{2800}", "a\u{00A0}b", "a\u{2003}b", "vps\u{FE0F}", "a\u{034F}b"] {
                try expectThrows("server name \(name.debugDescription)") { _ = try sample(hosts: [host(name: name)]) }
            }
            _ = try sample(hosts: [host(name: "prod box 2 (Zürich)")])

            // Whatever can be made can be read back, even at the limits.
            let many = (0..<50).map { "owner-\(String(repeating: "x", count: 80))/repo-\(String(format: "%02d", $0))-\(String(repeating: "y", count: 80))" }
            let large = try LeaseRequest(
                nonce: Array(0..<16), mac: String(repeating: "é", count: 64), repositories: many, hosts: [], issued: 1, until: 2,
                warnings: (0..<8).map { _ in String(repeating: "ü", count: 200) })
            try expectEqual(try LeaseRequest.parse(line: large.line), large)
        }

        run.check("lease differences: a renewal looks like one, and anything new is named") {
            let first = try sample()
            try expect(first.differences(from: nil).isFirst && first.differences(from: nil).addsSomething, "nothing approved before")
            let again = try sample(issued: 1_796_400_000, nonce: Array(1..<17))
            try expect(again.differences(from: first).isSameLease && !again.differences(from: first).addsSomething, "the same lease, a day later")

            let more = try sample(repositories: ["octo/app", "octo/site", "octo/secrets"])
            try expectEqual(more.differences(from: first).addedRepositories, ["octo/secrets"])
            try expect(!more.differences(from: first).isSameLease, "an added repository isn't a renewal")

            // The same server name with another host key is a new server.
            let rekeyed = host(fingerprint: "SHA256:" + String(repeating: "A", count: 43))
            let moved = try sample(hosts: [rekeyed]).differences(from: first)
            try expectEqual(moved.addedHosts, [rekeyed])
            try expectEqual(moved.removedHosts.map(\.fingerprint), [fingerprint])
            // So is the same server as another account, or with another agent key.
            let admin = host(user: "admin")
            try expectEqual(try sample(hosts: [admin]).differences(from: first).addedHosts, [admin])
            try expect(!(try sample(hosts: [admin]).differences(from: first).isSameLease), "another account isn't a renewal")
            let otherKey = host(key: "SHA256:" + String(repeating: "B", count: 42) + "A")
            try expectEqual(try sample(hosts: [otherKey]).differences(from: first).addedHosts, [otherKey])

            let longer = try sample(length: 3 * 86_400).differences(from: first)
            try expectEqual(longer.longerBy, 2 * 86_400)
            try expect(longer.addsSomething && !longer.isSameLease, "a longer lease is marked")
            let fewer = try sample(repositories: ["octo/app"], length: 3_600).differences(from: first)
            try expect(!fewer.addsSomething && !fewer.isSameLease, "less than before adds nothing, and isn't called the same")
            try expectEqual(fewer.removedRepositories, ["octo/site"])
        }

        // An approval is an ML-DSA-87 signature, which systems before iOS 26 and macOS 26 can't
        // make or check. There, the checks that need one are left out.
        if #available(iOS 26.0, macOS 26.0, *) {
            signatures(run)
        } else {
            run.leaveOut("lease approval signatures and the phone's key line: ML-DSA-87 needs iOS 26 or macOS 26")
        }
    }

    @available(iOS 26.0, macOS 26.0, *)
    private static func signatures(_ run: CheckRun) {
        run.check("lease approval: verifies OpenSSL's signature, for this request and key only") {
            let request = try sample()
            let approval = try LeaseApproval.parse(line: approvalLine)
            try expectEqual(approval.line, approvalLine)
            let key = try phoneKey()
            try expect(approval.approves(request, phoneKey: key), "the outside signature")
            try expect(!approval.approves(try sample(length: 86_401), phoneKey: key), "a lease one second longer")
            try expect(!approval.approves(try sample(repositories: ["octo/app", "octo/site", "octo/more"]), phoneKey: key), "an added repository")
            try expect(!approval.approves(try sample(nonce: Array(1..<17)), phoneKey: key), "another request's number")
            let other = try MLDSA87.PrivateKey()
            let otherKey = Bytes(other.publicKey.rawRepresentation)
            try expect(!approval.approves(request, phoneKey: otherKey), "another phone's key")
            // A request with the same number but different contents, signed for real by the other key.
            let signature = try other.signature(for: Data(LeaseApproval.message(for: request)))
            let fresh = try LeaseApproval(nonce: request.nonce, signature: Bytes(signature))
            try expect(fresh.approves(request, phoneKey: otherKey), "round trip")
            try expect(!fresh.approves(request, phoneKey: key), "signed by the wrong phone")
            var damaged = Array(approvalLine)
            damaged[damaged.count - 5] = damaged[damaged.count - 5] == "A" ? "B" : "A"
            try expect(!(try LeaseApproval.parse(line: String(damaged))).approves(request, phoneKey: key), "one character changed")
            try expectThrows("a cut-off approval") { _ = try LeaseApproval.parse(line: String(approvalLine.dropLast(4))) }
            try expectThrows("a request given as an approval") { _ = try LeaseApproval.parse(line: line) }
        }

        run.check("phone approval key: its line and fingerprint match the outside vector") {
            let key = try phoneKey()
            try expectEqual(key.count, ApprovalSignature.publicKeyLength)
            try expectEqual(try PhoneApprovalKey.line(publicKey: key), phoneLine)
            try expectEqual(try PhoneApprovalKey.parse(line: phoneLine + " "), key)
            try expectEqual(PhoneApprovalKey.fingerprint(publicKey: key), "129c-2766-418f-bd17-979b")
            try expectThrows("a key that is a byte short") { _ = try PhoneApprovalKey.line(publicKey: Array(key.dropLast())) }
            try expectThrows("a key that is a byte long") { _ = try PhoneApprovalKey.line(publicKey: key + [0]) }
            // What a build from before the change of key type sent: a point on P-256.
            try expectThrows("a P-256 point") { _ = try PhoneApprovalKey.parse(line: PhoneApprovalKey.linePrefix + Encoding.base64URL([4] + Bytes(repeating: 7, count: 64))) }
            try expectThrows("another kind of line") { _ = try PhoneApprovalKey.parse(line: line) }
        }
    }
}

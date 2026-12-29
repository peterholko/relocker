import CryptoKit
import Foundation
import RelockerCore
import RelockerLeases

/// Lease requests and answers as the owner's server carries them (RelockerLeases/LeaseRelay.swift).
/// `relay-vector.mjs`, in apps/apple/scripts, made the fixed values with OpenSSL and Node, so the
/// sealed form is checked against a second implementation.
@available(iOS 26.0, macOS 26.0, *)
enum LeaseRelayChecks {
    static let fingerprint =
        "WH2E-YFB2-GSQH-VCPD-7NZJ"
    static let sealingKeyHash =
        "c7b8fa0aa471d5ae18922d6ccad5b31e1d84f92ae723abfd13747018740a8530"
    static let sealedRequest =
        "IqUtYk6d8mZyG-HQYUxIGlMDW-5WGXQZza5pmYSwQFZphbfj0Neh1uk-ogbue3FKbRwLXz9t7hGSXqMW7WDfco1LJvO0CWqoe5WINpx3q8OilShkL8ZVp3wL9DuOwCDRqyInVuhyke6uwShpEIeVLslp-1RVDMRHDTGO__r9tJh2KZMgZuQhg-dw-TVTkPRtXJci4HgM0Kg6WNRQVuH2JZOhJfw8EoCQlf_1I_u2ATVaXNRnSNgPO17IbsXLC_Grk7gQsIzuL1JSOdrkM0hyAUcsqcdDjtAlw5UzM2yCT7NQeY34Mn0Le5jLbJrdTKWJoYS8D3vJRjjA-_-p7XGASggMSn0jzsRyIf5MCVO4dgreHqTlktIgqaDjY7OeDCIkhkiyzto2HsjYKOXIVrfxetytIWL4Wyvc5t25v-n_uGVy41BZU69R3PJbKtIx77RGRCq4OckyMP1YXVPIjVIoaWrNY2IYoE7IUNSLTijNBFMXbYWYSB9Cecea4gMvwbPG_8KBnOUpWO-nX9xQ3ZXjmgndDp_KzYWW51Dlvr4_NOGRtVqGoQ7jShTz8hy2Y46zaTBrSP1DE8dRDjJoiWbBtW3x0RLJYebb1p2tirLgsMXn4NxTv_D500Q74bsbMvqzbxUwbSmiVxLOPRr4DRTX6grmbsJB7HCO0cEruc0yCXGxOdOFHWvAH4nYm8gksdfm_xFNrQA5mK80B0ttto0dROVaZeCsjdPq4YRNS4xZaidaPRst84H8p7aPV1qdckHNH0EoIgsg9OB0bfWXf1XYJt6a5f8UFgKi-k2a4iViY-bclH3caKcfu8BzWd_2lucsD_b_G1QtW5cRVb6EpXViEcB1LNPr7I_KezKjd7uO5T3ehmpYZ9A0NahPkva1w7vhnLDhaiIEoIpNQune_AscmFJ2eD5rLva1Mo8SQNxQfsn_yQJr5T9v2SelYUk9GLO5soPJqdsXYsQnXkeIRGPU6mB5UdVFQgjlBTMagFhqoXVASdwygoGGKk_mPdWEjseaktC1v3kQIiw-hjUbcGNfRmppl1cPMglODImnxMasJ1CMbPzB4nApeKhlphh8SdUDWTnzGgfmSwlj76aEJqgR-RsL5qy7eudgYoZa0uASE8xhUOWK-5Os2xH7t3Y_cW06OdWAx51YE3zRvzMSYtUI3hVNfKSG-G41PQpSg0tDBv1OzscgCUzyYFIbmYBXt-Cnt_UmwehDr5d-hIAr84zFlL2Ot3wiWVXTrwsCBZOUpAdXeAYuXl0WdQbv0wXV4Vwdf0Z4EafaOGaHVNgqFaHv_TLBgQ47UaDbzQGrQjXn5ZfPf7BEatkLz56mc3xOTZP59Q7GdMqNLrKpluUFDy6u_UkWUA62igJEmfMpP_7HnCjWWHdzZXfYyo4a0aV1cza_4CyJoTgQ-lj8p6Vt87cVq1O3QwO3GnER1VE72SRZIcvB2LQ3RnEWjPrAARAe4NEiq8YJIDaqUbiSsP2hqyIbEmh0b4PfirMI9tGBE7jgseMePyQeNq8NgO0eqbMcfLvoghueUdDLyO_82iVM2pUmHd2ZEo076CixklgXiWtVlY2Rpz32fAlWmLOyTo1GFE_51z19KslgBgmX-7-z2_gGVbeSRwe_6YwrZNzqQeMBdcFDeP3__XTRn0pOBMeMaRWGs16h0BjAmSVLhuNaqC6hrzM88KI0qtXaN2ztamNse7C5TytEPcSkuhaeqwvMYt10bfNoZZC9-IPTO9WvodpQXsAiGbGHX5vaMtR0kzhkNe7CMz27iSaxU10SQuTPYYiBuJdRWpk9VbMhVNBgN2YGy_gbyIjCipsW6Q0ZYfstywwvlBiL0hBK81wXCdIwGYbdzyqtml3tvPe3uwJGwgsLfmu98Bkr0lnfvgmDflKNGra_cgSxcT-Yzm55qH8K0NwI43znOCTFzhqezbkYh35n7CgcQyRwrEdLJAaY8KQOTk571jIXsIMgJG2tGY6AcdQEYZJnRFufeMXDTkVOM8fZBG2ex7hnjT5JK_GHk_Y1qu2XfH9hgdcivn7iQ-Xq_kepDOGe3lJsxoVXRNHlpgwKNcO775uc2A3PGzjNT1LcAlCCFWKvMx7irLPR7tWh72edMIP1KTMemy2AXLmt7xeKOe_dm0egD0VCu0UAmgjXhdhAFhUsRgZnBo2apYHjUVld-HI8hGmKJ442v48ChhegPaCbR-UqwTHXLgaY1LBkAnN1fKBy1PXfr92DSgF2h6mQhUyHHXA2LrSNH1DMRoBJSdIkOEoA7o7CHQpl_pihlICIsEIlqKDwgxSa5_1vbBv2LOikZYxZNX7NXm5jTeD8lh-Heyw71NkBnQKrs0vx6S345hXamAKmIqdgDi3C6q8Gd1MJ90h2wSr19vntCn1uRg4-H-fCn7MokqSUpDvCebFtFxHK8_l0XIUdcU8DfNSh7yCC0rHI9-cp3RNm3sO63GYOrR9jFCsch7WByfsjOI8Yv5OU3Bj9U0TPZi_PwMhoxXTgiMDV9Dcp-_rPX86mh1qvuAPLYDfncjlOIEezqOK69eZ7Dz30oaU2jqFwh5fgr9TCycJsifQNJq8rjeW59MCRr2NKsCOniNGJEGMUO9NzbHf8K0XmHr3CkmEBlpFbp9c1PwLJf8INMUO97L7fxSyyaK-G2vfqe9Byef1E_zyNnoVXCBmJkjqjyrK4lSav3f22FjT9UPMeqNioZMfJ_KRW6mkJIj9NmwMdDXCkYh5n46IW28U86VqY-1tybMZcQ5mEFh6Kiwr5ef-LM7pWa94OtsP-ecDujS-BKXJOcHhLGAidUA38OGUGihyU0SRwVYk_5yhAy76Pi-Ux_8ZwBRTcx5o5oMIKqAaIgSG80xhIpG47eQ1OeDJJg5UhZ1PM5qyebrIQd71L_vKH6lVqGKa8GVYk2G6t8pYcw35OIy6UwHc_IUsKLET8M93aBWZHG7jMMZKtkNY9PRwoFY9lD3biD03vnZASv2DHq59wir_a2LW0JjbdICvVEWLWhut2tL6jGyEnQhdkLP96eL9rdsigDswpweUTntnkGgrGy_eXpIRvQGbviXmcjNss7VK_ajp8io6DgMWFlmAzuvj0RQ6CSd-4g-5gqRETFDlFo667fd3DPetVpW1vss8NjHGpQmGReXJ1J7y--q8fZVnlm5Ew5-nz3WJ1-vigr46DsssIniH_TwiLUMzWjXSYn94CPPELz36HBtydVT52E1eUC4r-WpQYMvVGakkA6Zy1Q5WuDM2esA4Oy-DSQxNi7RXuaC_9ukiICTm395WGic-5tPn_64Y-eGI4RyhgWWW6j2XIkxppDwCA-7lTfEYdo9dcNB6pfiUp8GL59gYoV5r1ToqVFGBhNu-WbliVLGhcxXYCkjzG0o7qRrQ9OqiT5FnKHFaxnVTABuOXBbUaNnZycxcz0HHVe7t7jQhbsxnu8r-c923VV4tefpAu7985oQyz-ZeyYboQOZ1mxDsyNvf6BuDRTnPpXXpsJ9ikww"
    static let sealedApproval =
        "J8txKaVl2cQnvg2aN_hpi8fQBxIjVUm2gIwGG8OEZgHfnQQtLl_bAG-qnneo7lpNVb3Y6OB53lzj8L5XbP4GXKu87Cdq2tF0G9N4J1nZ9q7kaTfXzRCkUk1Qn5eIOHD_6fbiucd8kkwKnodG1K77dhtGy6jGRcQRGP5SeQ3HIk3k1T17MLRx_N2VnK6jb56mrk7XhceE1dvE1I2ZuCWPcgEls_0G58AQiuLrtJ9HH5IdK2cLFnKcqYAed62VyquT7qOLA58MDRktwpOWosYqKjkW8-O9YoB54ka283e6xn-14I4qGN47H-4PeV-Jh_UJdZYCuksZipva2vuWaiNah0JyXi8GpTSp-S4v1xKH2VDBoxnt3NTl4n9dFdScby3KqxKE0Xm0gZh_D1wHMKEcwn2NIoTv-EJYXAJlJ1rnRw0IAVXZNXyvJz5CnclT0oGU_-Q-J7PzeczJBjEXIP6QtmB14UMhB_NP8-EhgmrjvLrd54N0W2_oOMnK0JwS3sp6l-lQG7QF9OXaEzqhOdf76SduIh-zfCIejlpj7asimTq6Zp1HvRHbP2qtKhI_pmt3pu9-7Lxua8OqEy2OHnljQnl-AdSd4mAftYgw7tXy2gtbosbmmfuK_WQ9t88G-HuPmj7VACkyl5xlPmhY6KEbpbnOx5OuOaVa98OrKKQ_oRVqvxH5EV2m8iqiOZ9mlHq5YpdL5FEKbt27kkNA5FKSq6XcICyPe0nukgc6-H6Lun8pBcVuI-Uzh-ZPcfk0SWIZXihkO1PxmLtx9ji6RRKZD_na8N4Qd3hAqBB5viqAQL-LcdPqEiG_-b7QbE7FfpRCa9RDt4a5bOknRwW8hrUQE2wZKeVN-gBJBN6VJYloo4UMfJkXEQFG2qk40JVkg-M_fIjgu6PZicp_cYz7NfwDBTcQqp9nyv5mydrLa8gYBVZ48rvg0P5fz5xNXpuWXKDjcYB4IYOt3A2WJz3jKlUNGd2oH8d33MR5ucvLlQzwIPk0_qTJjj4TmuQq5eb_M2dGMiccmfmbNJqnSvy69_U1vXKfQdbj4i-7YcLrJRWCXR7_AnqnUWPRGdDnpaP-Cj4NusRuuL8-hNldINQzfJlap8EQlEashXXxnYfc5vQfqnbBo_xwpaHWWCi13brCY-alU8PERM1DzOzHmN4lBi260XedRw0qRpJaNcMvmO12PTUCUxpoItJSPZNnoaY4WVELKRoFGABZx6HOyT4y0ZbnmSt2dPzICXHHtjYb2FRp1pmQYdrRWt-G9qmsQCuzvdXHUXK9BV3LI5lX1VCCleQE8R89Gk-StTK31pZRxSrkIYfOwRZ3hzP-U1W26PoBrCDdVH48ixed6I2OuWsPQec418nNJ2Sz0uL5ZjvjzvRX3z9ZRo-MZV4ugWfpp4b5SOvCyhscKNNA9bDjJUNLwK82syL64P-Kw8ygX2xZq8JO-dD7lGRrRoPsir6OrXD2HGJYTcYHiy02EtHTgvOsjMfGA9mI9XvJA738MXs4gN1DToHMt7UmYHHdz5C3ckzTSMgBc27j6KmltcxwmwZDbfCzLOYYo09BJXi6ub_ylsGKyCw4v6EvaJb_UudllovliMDPWyYZyMivW42nDPWt-ujOckFKECF_1y8dqlkUQ4MSj2PWb8kgjs8h1amgGc7eY2y6GDltfJ3zvgmS2zHUmqkIRipGb1Cy2j7KhsPW9SwlUgNslfVR3Fyfrx0az11YwGWvNqaUFHQ4MsAjEIW9TnCa52NlbRLHF-wpWwTsF5GZi8E4KukEHz55gYMGyhyP6ara2oPs6XIktlzm6PO_XbBzC7jQz9dzxKg1I-UcYGWQiJ2Kd14by_QXlei8gq96t2rVal16MzC5vDYqJzktlmRWex8R4QqQLPD73_gsE-4X_N-0i216WSp2yxcrJvvEkmgnKqfkA9sHQOaYhYpmxsr8FmOMJamiF1aTL1Wf8gtdY67gPbdvQc4xf84MVJuzt-WYPnsKSc1dOSp1HhxqUST90OdvJNApCHOhgGbcxi3rP4fkIh4apPwdrUNoK7tIeK9ptE7ejPl1RL4qPt-toYzCpxhtlhbSefuISdO5pmRZNTD-lYHM3xN001ryWs5OcdS5GQd8XN_HmejSBfH11cUdutkFPLtIU2mFU6gp4ivaHUCcJs7Ys57QlmhDJM74yII6YBaofPvw76nz4rxdeZwuQheKyAf6ZfmEmRF4izFdeY6dm8a3rJOs8oo9D-qOuIGFe9GT8ndUGb5gCAmtp0IwVzQEl-Yb6iXdFqZfXZvPq375moDQB2bS51hmeXBcjMKR4AiNs35OvJcSvj4riJF9YnQIuDzNsGXrO0ks1o-EwSCOiwEIt-jjtZOzH3rZDvoGdZCHOR7PHBxzKVoYxo0ISW2hD7N4KoJSMZ-K6anzYosnHgRP9oUPyx_YqkDQtgDAXpvTwqwVAz71j3avVhtM_T42Meu8St5BrqftQTWiXVj0OOENaTi-mIFPb71nLpmCc1_5tqiNeN4zJzVWwtr9mQYwMzwcdEfw2jQ0bQYe3-T5TDsIeT4ohlr5BPST33ncrfRa-Gw1GLUy5YKMS1lQ5xaX8rKzdb9grzfdO0jSPe2Mx20w1QwX4A14ShO0ppI1xvQdC6Tf0Ydy2DViXrGktvyUXqUPAP8V_2JDpWvTZVDok8uzcKyERJ9YDmDouccTefmXmBt_E4y7Bxs_a0zM-uNtSYY8BtodSbSP1oqiOhiYi8giK5Xj-HieEHLnyN2du7GyZrDyRy0h79VsjAoc1mwYoSIMyGMV7xLgFqApFs2TDpZcgbW6u4rjjwlVZG1UI2h6SjQRSKarY9Q7fbqdCm4zGTh7W4LlPzt6ieicYkTCRrus5O1--f3anj-pCvhrNhV3KYNE1oaK3mQRpqtkJ97cmGq9P2__EVRPg-qmKLzmCNbBYDMoVAKHGz_FGw93tF3omKwJldHNn8SAS7q3Xf7M-wsXRfIs5M8phFEY6mZeqRXpk4_DgLtm9Ng4iRaWdu0WcBYyt--FS8JG0QBG4XIGSzAuzDcIIUg7HKuUI8efs7xBqi7hIvmpTJedHtfufuZCmDJkcQYM-Oqi4dipglKj0AHKTc2qtEEVm3v_EClgckhg8xaQdgk1itx4H1d1p3v5PJIViUT7QZUF-AM5UaHZ93ygD0ekaTgD9huGW_GdEp0yoVqZ8YfGmURSCi-t3xyJxgr9z9wHA-Q5Rvdu3q0P6TPASdSirOX5Qd4Zc1HW2HqUL_WxZsX0db5uX9Wv5EwQlic0rNMtL_9E0uEDTtfqxTlJBTFZ5iBBGAsEfuleN_wfFYF0cj8XtvZyiXblKeFzqtJHM_MEU2b7ziTDdViMuntMnqGEAQ1bmO8edL43pH73eB0m0996LJEFKn7ZD4IE219_f94E9Jl5dFmxCMmFQf-7YSE8XrmITiQ75DSoVX-jmxeyiEMj6peTfqTl6esYyA4LMnwoXPBZ6l-QX4m8a849kKrIHHaDc_cfEleUVFe6Etyfc8X1p5y5EloMRjQ2l-CXfhfHSc3shUMHTezDYiPX5E8RrLoU3m_FEFTxGW2x7qTkeqbObZa1FCpjyEWKucFaiUE7UQlIbbveTsvpAKAmp2UXn3w1BJSr2lE1VopKOUgAvd4hdxeoVPypEAAgas_bNKrHuhHzam0wU_W40OU7C6apm7Znt4qfuxrhlXGsnz6K9yIRqnkQgdSXCTKvBhYb0M5WiVZh6IIzEBgiE76KMSNjLExz5qPsjvzJt9cMGzpCbT6rjMqlOnJRIL1eKEMnoGQxIWw6eBrf-l5ooBcKzTgQ_x62g2IFJ1USCw69SaB8mt0QXi3_aF9tW9q2MSfqV1-M_HrvPZ3CDGWM8d7sPmpx36iy8P-1kfczfNHVm_DDTH6VAS7433IACH5KtzmdvDZMebXZFvLomyWMkrAp_-CujDCncvmYwG_wIiRo1LvFKSmancWl14saol6AVBDoILFVDJbQ0HrKOnpPp5cbvl5uGKIOOVFtUSztiuim7E7AK4XUDT95Q5jy1hjtV_aADk7PRWey1r89UL4vSebyQ5rbCSyYIvDwGpBMYawh8bSMjPoPS79IPRtU6ZoZHwDSDxLtvo5O1sIVHCiiCmxWtkt_Uq1QikKdmIYiZiXXvrVwsjJ3-owT6mpnpS27sl5Zu23CHS86rv8JJrTD3dR97xBpxzi7zd_yFvAAOB3UX8BQEd3U4B_rXZDSy-O9VYvr5mcKKDKW2R99tDoEZTcQLLUZDhYK66FEo3uWuyO6Da1V2g1HZPy7v4SKzKgeXRoFjLCOplwpy2PkPzlBGMbtYViXcHkgAUUXpj4oMwmMFZMqbZ5ZI5mjsoHGAfI7kWm3McUBFeMM7CUePGyTa3nqSZ8qohXOSK29MqOyU9GCNJ0Ainv3t5i9H6C5z1NPE7wXpZRfYaZKDeHmA-94Q_DrpmujdxUSDHmI-XkNxHgi9uJrcRhZweG9lAOQyGPHMtmGBUF1X9LTtOj75uiVQuPNkKcfAZAXXmw1Fsry5aiEj0p0l5Xiqd5kFTVKllNDNvN3FEwswu0LIdP5zOyOKQ_-I4Y1sU3UUYRE5EruhauVjewxvkNGpEDJGfXoluVFqfCSocrM44d-GkXm130DcoOfHfl4XLKTY9fZ8OluEQmLmr0lM1OcQYatNo34z4wKZlFUeCwWjcepxmQLLRpADtEXS9W8fyx2N5u1YZuWQmVo4X52IYAcCYv6I4ohlUaUPdT6_e8rE0dhgtISxaXreG94dbDx-EomEgbWEmMSsPwEjJTC-bVk0oOE-pJbOMlzT_zkrjPgs-BAPuZECg0lrAwqgQ-vUlXmJ2cBF52Nm7OSGhLjrOdbqgaO2ueBBfGqD6SZ-rF2WkR01gRYnuFGHCUOyYf6qMtDKh7FLtBZr-m9y3jRaLFQQ8mBjlmllAaoNV7HgvN2HviG5AHmWr4oiaM5Fv0IQ5pxz3bWEBrhd29YKKJAj6RP5qj5NyrF-SyILnqBBCOnP4xDzCN_Dc7fBGz5KqST2Nhthm0JR2SDvKJZ8EEdjT-mPzIj9-yWuaErh4fqaZipPmMMNCuNvNLtT-Yo64HAyFIl6GE_flbFXWWAF4EBcO9Xgxak7gmy_WGOgVra-J65Od9TGVU1m0r8iKESE8idL8aeQAx7uuffMWvNWMkHKB4pdc4jv6IkrvPgTrPDfZKBvrClM6FewrmsWINWPTTBM3FnK3ur-5OLw43pgO_ciC-n16xNggD-ncOJyF7gtx8oa3xRRJ45P1FhMxp9gZF9c6mc43gOINACkw0Pa1Jaz9irTj8qdOTmxmBGw4EaS8ZSekto8B85qgT2okMuyOCe9anhNtZeNhdXjK7g-jmasBrGviZsVjx-92mjgb3lqcRhYzj3M517yubK4uPKivCxwauoNkiJF7qkw3CHCJ3kq1V1rcl2yapKO-1A3P4eWB0xrkNvOO7rsRdd0jKOW_tWBwGiPmlu1b0dSZRtZG9Av4l_WqG2sKtmqk7IDS4oxhIw3xiuWKkUbtH2UynDVRT-E27HiBf62o12HF7juNAz2aSsRMQpad2x84T12Hg4HTvFw-8DpsdiJ6zQnGj7jFo9ZdJXNG_mo5hTCbaGuPCD_7fHsbHuhuTH_5NUcEe4XhoOd077oOTRQRNH9KNZzWdeRqWW0c5-m-qz4JX1MOmzqUG10m8I05RgVU2R3V5WnTguJ4ZOsyoNCvx3g1tvjTI6sg-tPkJGR8ktvzI21gpQzI8cyMOMO_LmVrhU9V9XIlHtfBRXGU7U9QsxnlhxqRVPBDptKmyx2BKRfSlgZQ0dwPhr9ot-qEj242qy9ICbjr6eEOqmo9bl735l0CRAHE0n4FQoTCH5fDd2HGJLxu6ILHqCNHX1JW-1UUm5SBK3U9Mx1gdCaeA7lVLyFpVHL8ejit2q8UzwKiFvrf-lwpXBe5E7aix9hyjdUhl8vy0CdmJAfqdyw7XdbcehLrJtOlFxmYl4jb0JZXyGspbLuUyv8D3L4D-93g0RWqMA1200Te5n3-61vpVrmT9olwvpKDvKXfdDQS9Tenzf8q0OFZWMH-dxQYjw3KlG3rM5D8yA3DM-4izXpkF6iiqI2iBqjbYFzpWKlTxZaRjcKWPbZPdChFQufmguB0g68scfMyic8Nd7lbTeXdCHuGupmQkkOoeuMa6K-8aXPGUyUiPIqheU237pLFveFUT7ZdWE3yq8352Jic-O-8bHyg"

    /// The sealing key behind the fixed values: the bytes 0 to 63.
    private static let seed = Data(0..<64)

    /// An iPhone for the checks: its offer, and the private half of its sealing key.
    private struct Phone {
        let signer = CheckSigner()
        let offer: PhoneOffer
        let seed: Data

        init() throws {
            let sealing = try LeaseRelay.makeSealingKey()
            seed = sealing.seed
            offer = try PhoneOffer(approvalKey: signer.publicKey, sealingKey: sealing.publicKey)
        }
    }

    /// Seals whatever it is given, as a server that knows the iPhone's public keys could. Returns
    /// the key for the answer too. Written from the plan, not with LeaseRelay's own code.
    private static func forge(_ plain: Bytes, for offer: PhoneOffer) throws -> (sealed: Bytes, answerKey: Bytes) {
        let sent = try MLKEM1024.PublicKey(rawRepresentation: Data(offer.sealingKey)).encapsulate()
        let secret = sent.sharedSecret.withUnsafeBytes { Bytes($0) }, salt = Bytes(sent.encapsulated) + offer.bytes
        let request = Encoding.utf8("relocker-lease-relay-v1 request"), answer = Encoding.utf8("relocker-lease-relay-v1 answer")
        let key = Primitives.hkdfSHA256(secret, salt: salt, info: request)
        return (Bytes(sent.encapsulated) + (try Primitives.aesGCMSeal(key: key, plaintext: plain, aad: request)), Primitives.hkdfSHA256(secret, salt: salt, info: answer))
    }

    private static func sealAnswer(_ plain: Bytes, key: Bytes) throws -> Bytes {
        try Primitives.aesGCMSeal(key: key, plaintext: plain, aad: Encoding.utf8("relocker-lease-relay-v1 answer"))
    }

    /// The request's bytes as they are padded before sealing, with the length and the total that are asked for.
    private static func padded(_ bytes: Bytes, says count: Int? = nil, total: Int, last: UInt8 = 0) -> Bytes {
        var plain = withUnsafeBytes(of: UInt32(count ?? bytes.count).bigEndian) { Bytes($0) } + bytes
        plain += Bytes(repeating: 0, count: total - plain.count)
        plain[total - 1] = last
        return plain
    }

    /// The largest request the format allows.
    private static func largest() throws -> LeaseRequest {
        let owner = String(repeating: "o", count: 97)
        let repositories = (10..<60).map { "\(owner)\($0)/\(String(repeating: "r", count: 98))\($0)" }
        let hosts = (10..<30).map { LeaseChecks.host(name: String(repeating: "é", count: 64), user: String(repeating: "u", count: 62) + "\($0)") }
        return try LeaseRequest(
            nonce: Array(0..<16), mac: String(repeating: "é", count: 64), repositories: repositories, hosts: hosts, issued: 1_796_342_400, until: 1_796_346_000,
            warnings: Array(repeating: String(repeating: "é", count: 200), count: 8))
    }

    static func run(_ run: CheckRun) async {
        run.check("lease relay: opens what OpenSSL and Node sealed, both ways") {
            let sealing = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil)
            let sealingKey = Bytes(sealing.publicKey.rawRepresentation)
            try expectEqual(Encoding.hex(Primitives.sha256(sealingKey)), sealingKeyHash, "the same key from the same seed")
            let offer = try PhoneOffer(approvalKey: try LeaseChecks.phoneKey(), sealingKey: sealingKey)
            try expectEqual(offer.fingerprint, fingerprint)
            let opened = try LeaseRelay.open(try Encoding.fromBase64URL(sealedRequest), offer: offer, seed: seed)
            try expectEqual(opened.request, try LeaseChecks.sample())
            try expectEqual(opened.request.line, LeaseChecks.line, "the bytes the iPhone signs")
            guard case let .approved(approval) = try opened.answerKey.open(try Encoding.fromBase64URL(sealedApproval)) else {
                throw CheckFailure(description: "the answer should be an approval")
            }
            try expectEqual(approval.line, LeaseChecks.approvalLine)
            try expect(approval.approves(opened.request, phoneKey: offer.approvalKey), "and it approves the request")
        }

        run.check("lease relay: the iPhone's two keys have one form and one fingerprint") {
            let phone = try Phone(), other = try Phone()
            try expectEqual(Encoding.base64URL(phone.offer.bytes).count, 5_547, "what the server stores")
            try expectEqual(try PhoneOffer.parse(bytes: phone.offer.bytes), phone.offer)
            try expectThrows("a byte short") { _ = try PhoneOffer.parse(bytes: Array(phone.offer.bytes.dropLast())) }
            try expectThrows("a byte long") { _ = try PhoneOffer.parse(bytes: phone.offer.bytes + [0]) }
            try expectThrows("an approval key alone") { _ = try PhoneOffer.parse(bytes: phone.offer.approvalKey) }
            try expectThrows("the keys the wrong way round") { _ = try PhoneOffer.parse(bytes: phone.offer.sealingKey + phone.offer.approvalKey) }
            // Coefficients are below 3,329. All ones spells 4,095 in each place.
            try expectThrows("a sealing key that is no key") {
                _ = try PhoneOffer(approvalKey: phone.offer.approvalKey, sealingKey: Bytes(repeating: 0xff, count: PhoneOffer.sealingKeyLength))
            }
            // Either key changed changes it.
            let mixed = [
                try PhoneOffer(approvalKey: phone.offer.approvalKey, sealingKey: other.offer.sealingKey),
                try PhoneOffer(approvalKey: other.offer.approvalKey, sealingKey: phone.offer.sealingKey)
            ]
            try expectEqual(Set((mixed + [phone.offer, other.offer]).map(\.fingerprint)).count, 4)
            try expect(
                phone.offer.fingerprint.wholeMatch(of: #/[A-Z2-7]{4}(-[A-Z2-7]{4}){4}/#) != nil, "five groups of four: \(phone.offer.fingerprint)")
        }

        run.check("lease relay: a typed fingerprint has to be all there, and right") {
            let offer = try Phone().offer, print = offer.fingerprint
            for typed in [print, print.lowercased(), print.replacingOccurrences(of: "-", with: ""), " " + print.replacingOccurrences(of: "-", with: " ") + "\n"] {
                try expect(try offer.matches(typed: typed), "typed as \(typed.debugDescription)")
            }
            try expect(!(try offer.matches(typed: try Phone().offer.fingerprint)), "another iPhone's")
            for place in 0..<print.count where Array(print)[place] != "-" {
                var letters = Array(print)
                letters[place] = letters[place] == "A" ? "B" : "A"
                try expect(!(try offer.matches(typed: String(letters))), "a wrong letter at \(place)")
            }
            // Part of it must never pass for all of it, nor nothing at all.
            for typed in ["", " ", "-", String(print.prefix(4)), String(print.dropLast()), print + "A"] {
                try expectThrows("typed as \(typed.debugDescription)") { _ = try offer.matches(typed: typed) }
            }
            for wrong in ["0", "1", "8", "9", "É", "!"] {
                try expectThrows("a \(wrong), which no fingerprint has") { _ = try offer.matches(typed: wrong + print.dropFirst()) }
            }
            // A letter that only turns into A to Z when made upper-case ("ſ" gives S) isn't a second way in to anything.
            try expect(!(try offer.matches(typed: String(repeating: "ſ", count: 20))), "look-alikes")
        }

        run.check("lease relay: a sealed request opens for its iPhone alone, unchanged or not at all") {
            let phone = try Phone(), other = try Phone(), request = try LeaseChecks.sample()
            let (sealed, answerKey) = try LeaseRelay.seal(request, for: phone.offer)
            let opened = try LeaseRelay.open(sealed, offer: phone.offer, seed: phone.seed)
            try expectEqual(opened.request, request)
            try expectEqual(opened.answerKey, answerKey, "both ends have the key for the answer")
            try expect(try LeaseRelay.seal(request, for: phone.offer).sealed != sealed, "sealed afresh each time")

            try expectThrows("another iPhone") { _ = try LeaseRelay.open(sealed, offer: other.offer, seed: other.seed) }
            try expectThrows("a seed that isn't the offer's") { _ = try LeaseRelay.open(sealed, offer: phone.offer, seed: other.seed) }
            // Sealed for these two keys together: the same sealing key beside another approval key opens nothing.
            let mixed = try PhoneOffer(approvalKey: other.offer.approvalKey, sealingKey: phone.offer.sealingKey)
            try expectThrows("the sealing key under another approval key") { _ = try LeaseRelay.open(sealed, offer: mixed, seed: phone.seed) }

            for place in [0, 700, 1_567, 1_568, 1_579, 1_580, 2_000, sealed.count - 17, sealed.count - 1] {
                var changed = sealed
                changed[place] ^= 1
                try expectThrows("byte \(place) changed") { _ = try LeaseRelay.open(changed, offer: phone.offer, seed: phone.seed) }
            }
            for wrong in [[], Array(sealed.prefix(1_568)), Array(sealed.dropLast()), sealed + [0], Array(sealed.dropLast(1_024)), Bytes(repeating: 0, count: 60_000)] {
                try expectThrows("\(wrong.count) bytes") { _ = try LeaseRelay.open(wrong, offer: phone.offer, seed: phone.seed) }
            }
        }

        run.check("lease relay: sizes say little, and fit what the server takes") {
            let phone = try Phone()
            let one = try LeaseRelay.seal(try LeaseChecks.sample(repositories: ["o/a"], hosts: []), for: phone.offer).sealed
            let three = try LeaseRelay.seal(try LeaseChecks.sample(repositories: ["octo/a", "octo/b", "octo/c"]), for: phone.offer).sealed
            try expectEqual(one.count, three.count, "one repository, or three and a server")
            try expectEqual(one.count, LeaseRelay.sealedLengths.lowerBound)
            let large = try largest(), sealed = try LeaseRelay.seal(large, for: phone.offer).sealed
            try expect(LeaseRelay.sealedLengths.contains(sealed.count), "the largest request: \(large.bytes.count) bytes, \(sealed.count) sealed")
            try expectEqual(try LeaseRelay.open(sealed, offer: phone.offer, seed: phone.seed).request, large)
            let most = Encoding.base64URL(Bytes(repeating: 0, count: LeaseRelay.sealedLengths.upperBound)).count
            try expectEqual(most, 47_184)
            try expectEqual(Encoding.base64URL(Bytes(repeating: 0, count: LeaseAnswerKey.sealedLength)).count, 6_230, "every answer")
        }

        run.check("lease relay: a sealed request has one spelling, whoever sealed it") {
            let phone = try Phone(), bytes = try LeaseChecks.sample().bytes
            func open(_ plain: Bytes) throws -> LeaseRequest { try LeaseRelay.open(try forge(plain, for: phone.offer).sealed, offer: phone.offer, seed: phone.seed).request }
            try expectEqual(try open(padded(bytes, total: 1_024)).bytes, bytes, "the form the plan describes")
            try expectThrows("more padding than needed") { _ = try open(padded(bytes, total: 2_048)) }
            try expectThrows("padding that isn't zeros") { _ = try open(padded(bytes, total: 1_024, last: 1)) }
            try expectThrows("a length past the end") { _ = try open(padded(bytes, says: 1_021, total: 1_024)) }
            try expectThrows("a huge length") { _ = try open(padded(bytes, says: Int(UInt32.max), total: 1_024)) }
            try expectThrows("a length that cuts the request short") { _ = try open(padded(bytes, says: bytes.count - 1, total: 1_024)) }
            try expectThrows("no request") { _ = try open(padded([], total: 1_024)) }
            let spaced = Encoding.utf8(" ") + bytes
            try expectThrows("a request spelled another way") { _ = try open(padded(spaced, total: 1_024)) }
        }

        run.check("lease relay: an answer is for one request, and says nothing by its size") {
            let phone = try Phone(), request = try LeaseChecks.sample()
            let approval = try LeaseApproval.parse(line: LeaseChecks.approvalLine)
            let (sealed, macKey) = try LeaseRelay.seal(request, for: phone.offer)
            let phoneKey = try LeaseRelay.open(sealed, offer: phone.offer, seed: phone.seed).answerKey
            let yes = try phoneKey.seal(.approved(approval)), no = try phoneKey.seal(.declined)
            try expectEqual(try macKey.open(yes), .approved(approval))
            try expectEqual(try macKey.open(no), .declined)
            try expectEqual(yes.count, no.count)
            try expectEqual(yes.count, LeaseAnswerKey.sealedLength)

            // The same request sealed again has another key: an answer can't be moved to it.
            let again = try LeaseRelay.seal(request, for: phone.offer).answerKey
            for answer in [yes, no] { try expectThrows("an answer to another sealing") { _ = try again.open(answer) } }
            var changed = no
            changed[20] ^= 3
            for junk in [changed, [], Array(yes.dropLast()), yes + [0], Bytes(repeating: 0, count: yes.count), sealed] {
                try expectThrows("junk of \(junk.count) bytes") { _ = try macKey.open(junk) }
            }

            let forged = try forge(padded(request.bytes, total: 1_024), for: phone.offer)
            let key = try LeaseRelay.open(forged.sealed, offer: phone.offer, seed: phone.seed).answerKey
            let empty = Bytes(repeating: 0, count: 4_643)
            try expectEqual(try key.open(try sealAnswer([2] + empty, key: forged.answerKey)), .declined, "the form the plan describes")
            try expectThrows("a kind nobody knows") { _ = try key.open(try sealAnswer([3] + empty, key: forged.answerKey)) }
            try expectThrows("a decline with something in it") { _ = try key.open(try sealAnswer([2] + empty.dropLast() + [1], key: forged.answerKey)) }
            try expectThrows("a short decline") { _ = try key.open(try sealAnswer([2], key: forged.answerKey)) }
        }

        await run.check("lease relay: from the Mac to the iPhone and back, and the signature still decides") {
            let phone = try Phone(), thief = try Phone(), request = try LeaseChecks.sample()
            let (sealed, macKey) = try LeaseRelay.seal(request, for: phone.offer)
            let opened = try LeaseRelay.open(sealed, offer: phone.offer, seed: phone.seed)
            let approver = try LeaseApprover(signer: phone.signer)
            let approval = try await approver.approve(try approver.read(opened.request.line, lastApproved: nil)) { _ in }
            guard case let .approved(received) = try macKey.open(try opened.answerKey.seal(.approved(approval))) else {
                throw CheckFailure(description: "the answer should be an approval")
            }
            try expect(received.approves(request, phoneKey: phone.offer.approvalKey), "the Mac's own check")

            // Someone with the sealing key, but not the iPhone's face, can read and answer. The
            // Mac's check is the same as ever, so the answer approves nothing.
            let theirs = try await LeaseApprover(signer: thief.signer).approve(try LeaseApprover(signer: thief.signer).read(opened.request.line, lastApproved: nil)) { _ in }
            guard case let .approved(stolen) = try macKey.open(try opened.answerKey.seal(.approved(theirs))) else {
                throw CheckFailure(description: "the answer should read as an approval")
            }
            try expect(!stolen.approves(request, phoneKey: phone.offer.approvalKey), "signed by another key")
        }
    }
}

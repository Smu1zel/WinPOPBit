; popcnt.s
;
; 10 POPCNT_BODY_RET bodies + 107 popcnt thunks (Windows 11 27H2 build 29712)
;   fragment A (DRVPRX) : 0x00C4C660 .. 0x00C4CFC8 (2408 bytes)
;   fragment B (fothk)  : 0x00C4D140 .. 0x00C4D379 (569 bytes)
;   total popcnt.bin    : 2977 bytes
;
; Note: POPCNT thunks are build-specific (site RVAs & body jump targets depend on
;       the target ntoskrnl.exe). For generic multi-build patching, build.py generates
;       them dynamically, whereas ssse3_sse41.s / ssse3_sse41.bin are 27H2-only.

; ========================================================================
; Fragment A (DRVPRX): 0x00C4C660 .. 0x00C4CFC8
; ========================================================================
0000000000c4c660 <.data>:
  c4c660:	48 83 ec 08          	sub    rsp,0x8
  c4c664:	50                   	push   rax
  c4c665:	52                   	push   rdx
  c4c666:	41 50                	push   r8
  c4c668:	4c 89 d0             	mov    rax,r10
  c4c66b:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c672:	55 55 55 
  c4c675:	48 89 c2             	mov    rdx,rax
  c4c678:	48 d1 ea             	shr    rdx,1
  c4c67b:	4c 21 c2             	and    rdx,r8
  c4c67e:	48 29 d0             	sub    rax,rdx
  c4c681:	48 89 c2             	mov    rdx,rax
  c4c684:	48 c1 ea 02          	shr    rdx,0x2
  c4c688:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c68f:	33 33 33 
  c4c692:	4c 21 c0             	and    rax,r8
  c4c695:	4c 21 c2             	and    rdx,r8
  c4c698:	48 01 d0             	add    rax,rdx
  c4c69b:	48 89 c2             	mov    rdx,rax
  c4c69e:	48 c1 ea 04          	shr    rdx,0x4
  c4c6a2:	48 01 d0             	add    rax,rdx
  c4c6a5:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c6ac:	0f 0f 0f 
  c4c6af:	4c 21 c0             	and    rax,r8
  c4c6b2:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c6b9:	01 01 01 
  c4c6bc:	49 0f af c0          	imul   rax,r8
  c4c6c0:	48 c1 e8 38          	shr    rax,0x38
  c4c6c4:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c6c9:	41 58                	pop    r8
  c4c6cb:	5a                   	pop    rdx
  c4c6cc:	58                   	pop    rax
  c4c6cd:	4c 8b 14 24          	mov    r10,QWORD PTR [rsp]
  c4c6d1:	48 83 c4 08          	add    rsp,0x8
  c4c6d5:	4d 85 d2             	test   r10,r10
  c4c6d8:	c3                   	ret
  c4c6d9:	00 00                	add    BYTE PTR [rax],al
  c4c6db:	00 00                	add    BYTE PTR [rax],al
  c4c6dd:	00 00                	add    BYTE PTR [rax],al
  c4c6df:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c6e2:	ec                   	in     al,dx
  c4c6e3:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c6e6:	41 50                	push   r8
  c4c6e8:	4c 89 e0             	mov    rax,r12
  c4c6eb:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c6f2:	55 55 55 
  c4c6f5:	48 89 c2             	mov    rdx,rax
  c4c6f8:	48 d1 ea             	shr    rdx,1
  c4c6fb:	4c 21 c2             	and    rdx,r8
  c4c6fe:	48 29 d0             	sub    rax,rdx
  c4c701:	48 89 c2             	mov    rdx,rax
  c4c704:	48 c1 ea 02          	shr    rdx,0x2
  c4c708:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c70f:	33 33 33 
  c4c712:	4c 21 c0             	and    rax,r8
  c4c715:	4c 21 c2             	and    rdx,r8
  c4c718:	48 01 d0             	add    rax,rdx
  c4c71b:	48 89 c2             	mov    rdx,rax
  c4c71e:	48 c1 ea 04          	shr    rdx,0x4
  c4c722:	48 01 d0             	add    rax,rdx
  c4c725:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c72c:	0f 0f 0f 
  c4c72f:	4c 21 c0             	and    rax,r8
  c4c732:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c739:	01 01 01 
  c4c73c:	49 0f af c0          	imul   rax,r8
  c4c740:	48 c1 e8 38          	shr    rax,0x38
  c4c744:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c749:	41 58                	pop    r8
  c4c74b:	5a                   	pop    rdx
  c4c74c:	58                   	pop    rax
  c4c74d:	4c 8b 24 24          	mov    r12,QWORD PTR [rsp]
  c4c751:	48 83 c4 08          	add    rsp,0x8
  c4c755:	4d 85 e4             	test   r12,r12
  c4c758:	c3                   	ret
  c4c759:	00 00                	add    BYTE PTR [rax],al
  c4c75b:	00 00                	add    BYTE PTR [rax],al
  c4c75d:	00 00                	add    BYTE PTR [rax],al
  c4c75f:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c762:	ec                   	in     al,dx
  c4c763:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c766:	41 50                	push   r8
  c4c768:	4c 89 e8             	mov    rax,r13
  c4c76b:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c772:	55 55 55 
  c4c775:	48 89 c2             	mov    rdx,rax
  c4c778:	48 d1 ea             	shr    rdx,1
  c4c77b:	4c 21 c2             	and    rdx,r8
  c4c77e:	48 29 d0             	sub    rax,rdx
  c4c781:	48 89 c2             	mov    rdx,rax
  c4c784:	48 c1 ea 02          	shr    rdx,0x2
  c4c788:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c78f:	33 33 33 
  c4c792:	4c 21 c0             	and    rax,r8
  c4c795:	4c 21 c2             	and    rdx,r8
  c4c798:	48 01 d0             	add    rax,rdx
  c4c79b:	48 89 c2             	mov    rdx,rax
  c4c79e:	48 c1 ea 04          	shr    rdx,0x4
  c4c7a2:	48 01 d0             	add    rax,rdx
  c4c7a5:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c7ac:	0f 0f 0f 
  c4c7af:	4c 21 c0             	and    rax,r8
  c4c7b2:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c7b9:	01 01 01 
  c4c7bc:	49 0f af c0          	imul   rax,r8
  c4c7c0:	48 c1 e8 38          	shr    rax,0x38
  c4c7c4:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c7c9:	41 58                	pop    r8
  c4c7cb:	5a                   	pop    rdx
  c4c7cc:	58                   	pop    rax
  c4c7cd:	4c 8b 2c 24          	mov    r13,QWORD PTR [rsp]
  c4c7d1:	48 83 c4 08          	add    rsp,0x8
  c4c7d5:	4d 85 ed             	test   r13,r13
  c4c7d8:	c3                   	ret
  c4c7d9:	00 00                	add    BYTE PTR [rax],al
  c4c7db:	00 00                	add    BYTE PTR [rax],al
  c4c7dd:	00 00                	add    BYTE PTR [rax],al
  c4c7df:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c7e2:	ec                   	in     al,dx
  c4c7e3:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c7e6:	41 50                	push   r8
  c4c7e8:	4c 89 f8             	mov    rax,r15
  c4c7eb:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c7f2:	55 55 55 
  c4c7f5:	48 89 c2             	mov    rdx,rax
  c4c7f8:	48 d1 ea             	shr    rdx,1
  c4c7fb:	4c 21 c2             	and    rdx,r8
  c4c7fe:	48 29 d0             	sub    rax,rdx
  c4c801:	48 89 c2             	mov    rdx,rax
  c4c804:	48 c1 ea 02          	shr    rdx,0x2
  c4c808:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c80f:	33 33 33 
  c4c812:	4c 21 c0             	and    rax,r8
  c4c815:	4c 21 c2             	and    rdx,r8
  c4c818:	48 01 d0             	add    rax,rdx
  c4c81b:	48 89 c2             	mov    rdx,rax
  c4c81e:	48 c1 ea 04          	shr    rdx,0x4
  c4c822:	48 01 d0             	add    rax,rdx
  c4c825:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c82c:	0f 0f 0f 
  c4c82f:	4c 21 c0             	and    rax,r8
  c4c832:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c839:	01 01 01 
  c4c83c:	49 0f af c0          	imul   rax,r8
  c4c840:	48 c1 e8 38          	shr    rax,0x38
  c4c844:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c849:	41 58                	pop    r8
  c4c84b:	5a                   	pop    rdx
  c4c84c:	58                   	pop    rax
  c4c84d:	4c 8b 3c 24          	mov    r15,QWORD PTR [rsp]
  c4c851:	48 83 c4 08          	add    rsp,0x8
  c4c855:	4d 85 ff             	test   r15,r15
  c4c858:	c3                   	ret
  c4c859:	00 00                	add    BYTE PTR [rax],al
  c4c85b:	00 00                	add    BYTE PTR [rax],al
  c4c85d:	00 00                	add    BYTE PTR [rax],al
  c4c85f:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c862:	ec                   	in     al,dx
  c4c863:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c866:	41 50                	push   r8
  c4c868:	4c 89 c0             	mov    rax,r8
  c4c86b:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c872:	55 55 55 
  c4c875:	48 89 c2             	mov    rdx,rax
  c4c878:	48 d1 ea             	shr    rdx,1
  c4c87b:	4c 21 c2             	and    rdx,r8
  c4c87e:	48 29 d0             	sub    rax,rdx
  c4c881:	48 89 c2             	mov    rdx,rax
  c4c884:	48 c1 ea 02          	shr    rdx,0x2
  c4c888:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c88f:	33 33 33 
  c4c892:	4c 21 c0             	and    rax,r8
  c4c895:	4c 21 c2             	and    rdx,r8
  c4c898:	48 01 d0             	add    rax,rdx
  c4c89b:	48 89 c2             	mov    rdx,rax
  c4c89e:	48 c1 ea 04          	shr    rdx,0x4
  c4c8a2:	48 01 d0             	add    rax,rdx
  c4c8a5:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c8ac:	0f 0f 0f 
  c4c8af:	4c 21 c0             	and    rax,r8
  c4c8b2:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c8b9:	01 01 01 
  c4c8bc:	49 0f af c0          	imul   rax,r8
  c4c8c0:	48 c1 e8 38          	shr    rax,0x38
  c4c8c4:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c8c9:	41 58                	pop    r8
  c4c8cb:	5a                   	pop    rdx
  c4c8cc:	58                   	pop    rax
  c4c8cd:	4c 8b 04 24          	mov    r8,QWORD PTR [rsp]
  c4c8d1:	48 83 c4 08          	add    rsp,0x8
  c4c8d5:	4d 85 c0             	test   r8,r8
  c4c8d8:	c3                   	ret
  c4c8d9:	00 00                	add    BYTE PTR [rax],al
  c4c8db:	00 00                	add    BYTE PTR [rax],al
  c4c8dd:	00 00                	add    BYTE PTR [rax],al
  c4c8df:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c8e2:	ec                   	in     al,dx
  c4c8e3:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c8e6:	41 50                	push   r8
  c4c8e8:	4c 89 c8             	mov    rax,r9
  c4c8eb:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c8f2:	55 55 55 
  c4c8f5:	48 89 c2             	mov    rdx,rax
  c4c8f8:	48 d1 ea             	shr    rdx,1
  c4c8fb:	4c 21 c2             	and    rdx,r8
  c4c8fe:	48 29 d0             	sub    rax,rdx
  c4c901:	48 89 c2             	mov    rdx,rax
  c4c904:	48 c1 ea 02          	shr    rdx,0x2
  c4c908:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c90f:	33 33 33 
  c4c912:	4c 21 c0             	and    rax,r8
  c4c915:	4c 21 c2             	and    rdx,r8
  c4c918:	48 01 d0             	add    rax,rdx
  c4c91b:	48 89 c2             	mov    rdx,rax
  c4c91e:	48 c1 ea 04          	shr    rdx,0x4
  c4c922:	48 01 d0             	add    rax,rdx
  c4c925:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c92c:	0f 0f 0f 
  c4c92f:	4c 21 c0             	and    rax,r8
  c4c932:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c939:	01 01 01 
  c4c93c:	49 0f af c0          	imul   rax,r8
  c4c940:	48 c1 e8 38          	shr    rax,0x38
  c4c944:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c949:	41 58                	pop    r8
  c4c94b:	5a                   	pop    rdx
  c4c94c:	58                   	pop    rax
  c4c94d:	4c 8b 0c 24          	mov    r9,QWORD PTR [rsp]
  c4c951:	48 83 c4 08          	add    rsp,0x8
  c4c955:	4d 85 c9             	test   r9,r9
  c4c958:	c3                   	ret
  c4c959:	00 00                	add    BYTE PTR [rax],al
  c4c95b:	00 00                	add    BYTE PTR [rax],al
  c4c95d:	00 00                	add    BYTE PTR [rax],al
  c4c95f:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c962:	ec                   	in     al,dx
  c4c963:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c966:	41 50                	push   r8
  c4c968:	48 89 c0             	mov    rax,rax
  c4c96b:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c972:	55 55 55 
  c4c975:	48 89 c2             	mov    rdx,rax
  c4c978:	48 d1 ea             	shr    rdx,1
  c4c97b:	4c 21 c2             	and    rdx,r8
  c4c97e:	48 29 d0             	sub    rax,rdx
  c4c981:	48 89 c2             	mov    rdx,rax
  c4c984:	48 c1 ea 02          	shr    rdx,0x2
  c4c988:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4c98f:	33 33 33 
  c4c992:	4c 21 c0             	and    rax,r8
  c4c995:	4c 21 c2             	and    rdx,r8
  c4c998:	48 01 d0             	add    rax,rdx
  c4c99b:	48 89 c2             	mov    rdx,rax
  c4c99e:	48 c1 ea 04          	shr    rdx,0x4
  c4c9a2:	48 01 d0             	add    rax,rdx
  c4c9a5:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4c9ac:	0f 0f 0f 
  c4c9af:	4c 21 c0             	and    rax,r8
  c4c9b2:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4c9b9:	01 01 01 
  c4c9bc:	49 0f af c0          	imul   rax,r8
  c4c9c0:	48 c1 e8 38          	shr    rax,0x38
  c4c9c4:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4c9c9:	41 58                	pop    r8
  c4c9cb:	5a                   	pop    rdx
  c4c9cc:	58                   	pop    rax
  c4c9cd:	48 8b 04 24          	mov    rax,QWORD PTR [rsp]
  c4c9d1:	48 83 c4 08          	add    rsp,0x8
  c4c9d5:	48 85 c0             	test   rax,rax
  c4c9d8:	c3                   	ret
  c4c9d9:	00 00                	add    BYTE PTR [rax],al
  c4c9db:	00 00                	add    BYTE PTR [rax],al
  c4c9dd:	00 00                	add    BYTE PTR [rax],al
  c4c9df:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4c9e2:	ec                   	in     al,dx
  c4c9e3:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4c9e6:	41 50                	push   r8
  c4c9e8:	48 89 e8             	mov    rax,rbp
  c4c9eb:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4c9f2:	55 55 55 
  c4c9f5:	48 89 c2             	mov    rdx,rax
  c4c9f8:	48 d1 ea             	shr    rdx,1
  c4c9fb:	4c 21 c2             	and    rdx,r8
  c4c9fe:	48 29 d0             	sub    rax,rdx
  c4ca01:	48 89 c2             	mov    rdx,rax
  c4ca04:	48 c1 ea 02          	shr    rdx,0x2
  c4ca08:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4ca0f:	33 33 33 
  c4ca12:	4c 21 c0             	and    rax,r8
  c4ca15:	4c 21 c2             	and    rdx,r8
  c4ca18:	48 01 d0             	add    rax,rdx
  c4ca1b:	48 89 c2             	mov    rdx,rax
  c4ca1e:	48 c1 ea 04          	shr    rdx,0x4
  c4ca22:	48 01 d0             	add    rax,rdx
  c4ca25:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4ca2c:	0f 0f 0f 
  c4ca2f:	4c 21 c0             	and    rax,r8
  c4ca32:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4ca39:	01 01 01 
  c4ca3c:	49 0f af c0          	imul   rax,r8
  c4ca40:	48 c1 e8 38          	shr    rax,0x38
  c4ca44:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4ca49:	41 58                	pop    r8
  c4ca4b:	5a                   	pop    rdx
  c4ca4c:	58                   	pop    rax
  c4ca4d:	48 8b 2c 24          	mov    rbp,QWORD PTR [rsp]
  c4ca51:	48 83 c4 08          	add    rsp,0x8
  c4ca55:	48 85 ed             	test   rbp,rbp
  c4ca58:	c3                   	ret
  c4ca59:	00 00                	add    BYTE PTR [rax],al
  c4ca5b:	00 00                	add    BYTE PTR [rax],al
  c4ca5d:	00 00                	add    BYTE PTR [rax],al
  c4ca5f:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4ca62:	ec                   	in     al,dx
  c4ca63:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4ca66:	41 50                	push   r8
  c4ca68:	48 89 c8             	mov    rax,rcx
  c4ca6b:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4ca72:	55 55 55 
  c4ca75:	48 89 c2             	mov    rdx,rax
  c4ca78:	48 d1 ea             	shr    rdx,1
  c4ca7b:	4c 21 c2             	and    rdx,r8
  c4ca7e:	48 29 d0             	sub    rax,rdx
  c4ca81:	48 89 c2             	mov    rdx,rax
  c4ca84:	48 c1 ea 02          	shr    rdx,0x2
  c4ca88:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4ca8f:	33 33 33 
  c4ca92:	4c 21 c0             	and    rax,r8
  c4ca95:	4c 21 c2             	and    rdx,r8
  c4ca98:	48 01 d0             	add    rax,rdx
  c4ca9b:	48 89 c2             	mov    rdx,rax
  c4ca9e:	48 c1 ea 04          	shr    rdx,0x4
  c4caa2:	48 01 d0             	add    rax,rdx
  c4caa5:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4caac:	0f 0f 0f 
  c4caaf:	4c 21 c0             	and    rax,r8
  c4cab2:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4cab9:	01 01 01 
  c4cabc:	49 0f af c0          	imul   rax,r8
  c4cac0:	48 c1 e8 38          	shr    rax,0x38
  c4cac4:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4cac9:	41 58                	pop    r8
  c4cacb:	5a                   	pop    rdx
  c4cacc:	58                   	pop    rax
  c4cacd:	48 8b 0c 24          	mov    rcx,QWORD PTR [rsp]
  c4cad1:	48 83 c4 08          	add    rsp,0x8
  c4cad5:	48 85 c9             	test   rcx,rcx
  c4cad8:	c3                   	ret
  c4cad9:	00 00                	add    BYTE PTR [rax],al
  c4cadb:	00 00                	add    BYTE PTR [rax],al
  c4cadd:	00 00                	add    BYTE PTR [rax],al
  c4cadf:	00 48 83             	add    BYTE PTR [rax-0x7d],cl
  c4cae2:	ec                   	in     al,dx
  c4cae3:	08 50 52             	or     BYTE PTR [rax+0x52],dl
  c4cae6:	41 50                	push   r8
  c4cae8:	48 89 d0             	mov    rax,rdx
  c4caeb:	49 b8 55 55 55 55 55 	movabs r8,0x5555555555555555
  c4caf2:	55 55 55 
  c4caf5:	48 89 c2             	mov    rdx,rax
  c4caf8:	48 d1 ea             	shr    rdx,1
  c4cafb:	4c 21 c2             	and    rdx,r8
  c4cafe:	48 29 d0             	sub    rax,rdx
  c4cb01:	48 89 c2             	mov    rdx,rax
  c4cb04:	48 c1 ea 02          	shr    rdx,0x2
  c4cb08:	49 b8 33 33 33 33 33 	movabs r8,0x3333333333333333
  c4cb0f:	33 33 33 
  c4cb12:	4c 21 c0             	and    rax,r8
  c4cb15:	4c 21 c2             	and    rdx,r8
  c4cb18:	48 01 d0             	add    rax,rdx
  c4cb1b:	48 89 c2             	mov    rdx,rax
  c4cb1e:	48 c1 ea 04          	shr    rdx,0x4
  c4cb22:	48 01 d0             	add    rax,rdx
  c4cb25:	49 b8 0f 0f 0f 0f 0f 	movabs r8,0xf0f0f0f0f0f0f0f
  c4cb2c:	0f 0f 0f 
  c4cb2f:	4c 21 c0             	and    rax,r8
  c4cb32:	49 b8 01 01 01 01 01 	movabs r8,0x101010101010101
  c4cb39:	01 01 01 
  c4cb3c:	49 0f af c0          	imul   rax,r8
  c4cb40:	48 c1 e8 38          	shr    rax,0x38
  c4cb44:	48 89 44 24 18       	mov    QWORD PTR [rsp+0x18],rax
  c4cb49:	41 58                	pop    r8
  c4cb4b:	5a                   	pop    rdx
  c4cb4c:	58                   	pop    rax
  c4cb4d:	48 8b 14 24          	mov    rdx,QWORD PTR [rsp]
  c4cb51:	48 83 c4 08          	add    rsp,0x8
  c4cb55:	48 85 d2             	test   rdx,rdx
  c4cb58:	c3                   	ret
  c4cb59:	00 00                	add    BYTE PTR [rax],al
  c4cb5b:	00 00                	add    BYTE PTR [rax],al
  c4cb5d:	00 00                	add    BYTE PTR [rax],al
  c4cb5f:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4cb62:	c1 e9 f8             	shr    ecx,0xf8
  c4cb65:	fe                   	(bad)
  c4cb66:	ff                   	(bad)
  c4cb67:	ff 00                	inc    DWORD PTR [rax]
  c4cb69:	00 00                	add    BYTE PTR [rax],al
  c4cb6b:	00 00                	add    BYTE PTR [rax],al
  c4cb6d:	00 00                	add    BYTE PTR [rax],al
  c4cb6f:	00 4c 89 c0          	add    BYTE PTR [rcx+rcx*4-0x40],cl
  c4cb73:	e9 e8 fd ff ff       	jmp    0xc4c960
	...
  c4cb80:	48 89 d0             	mov    rax,rdx
  c4cb83:	e9 d8 fd ff ff       	jmp    0xc4c960
	...
  c4cb90:	4c 89 d0             	mov    rax,r10
  c4cb93:	e9 c8 fd ff ff       	jmp    0xc4c960
	...
  c4cba0:	48 89 d0             	mov    rax,rdx
  c4cba3:	e9 b8 fd ff ff       	jmp    0xc4c960
	...
  c4cbb0:	48 89 c8             	mov    rax,rcx
  c4cbb3:	e9 a8 fd ff ff       	jmp    0xc4c960
	...
  c4cbc0:	48 89 d0             	mov    rax,rdx
  c4cbc3:	e9 98 fd ff ff       	jmp    0xc4c960
	...
  c4cbd0:	48 89 c8             	mov    rax,rcx
  c4cbd3:	e9 88 fd ff ff       	jmp    0xc4c960
	...
  c4cbe0:	48 89 c1             	mov    rcx,rax
  c4cbe3:	e9 78 fe ff ff       	jmp    0xc4ca60
	...
  c4cbf0:	4c 89 f8             	mov    rax,r15
  c4cbf3:	e9 68 fd ff ff       	jmp    0xc4c960
	...
  c4cc00:	4c 89 d9             	mov    rcx,r11
  c4cc03:	e9 58 fe ff ff       	jmp    0xc4ca60
	...
  c4cc10:	48 89 c1             	mov    rcx,rax
  c4cc13:	e9 48 fe ff ff       	jmp    0xc4ca60
	...
  c4cc20:	49 89 f2             	mov    r10,rsi
  c4cc23:	e9 38 fa ff ff       	jmp    0xc4c660
	...
  c4cc30:	4c 89 d9             	mov    rcx,r11
  c4cc33:	e9 28 fe ff ff       	jmp    0xc4ca60
	...
  c4cc40:	4c 89 d1             	mov    rcx,r10
  c4cc43:	e9 18 fe ff ff       	jmp    0xc4ca60
	...
  c4cc50:	49 89 f9             	mov    r9,rdi
  c4cc53:	e9 88 fc ff ff       	jmp    0xc4c8e0
	...
  c4cc60:	48 89 c0             	mov    rax,rax
  c4cc63:	e9 f8 fc ff ff       	jmp    0xc4c960
	...
  c4cc70:	49 8b 4c c4 08       	mov    rcx,QWORD PTR [r12+rax*8+0x8]
  c4cc75:	e9 e6 fd ff ff       	jmp    0xc4ca60
  c4cc7a:	00 00                	add    BYTE PTR [rax],al
  c4cc7c:	00 00                	add    BYTE PTR [rax],al
  c4cc7e:	00 00                	add    BYTE PTR [rax],al
  c4cc80:	4b 8b 4c c1 08       	mov    rcx,QWORD PTR [r9+r8*8+0x8]
  c4cc85:	e9 d6 fd ff ff       	jmp    0xc4ca60
  c4cc8a:	00 00                	add    BYTE PTR [rax],al
  c4cc8c:	00 00                	add    BYTE PTR [rax],al
  c4cc8e:	00 00                	add    BYTE PTR [rax],al
  c4cc90:	48 8b 4c c4 50       	mov    rcx,QWORD PTR [rsp+rax*8+0x50]
  c4cc95:	e9 c6 fd ff ff       	jmp    0xc4ca60
  c4cc9a:	00 00                	add    BYTE PTR [rax],al
  c4cc9c:	00 00                	add    BYTE PTR [rax],al
  c4cc9e:	00 00                	add    BYTE PTR [rax],al
  c4cca0:	48 8b 8c c5 98 03 00 	mov    rcx,QWORD PTR [rbp+rax*8+0x398]
  c4cca7:	00 
  c4cca8:	e9 b3 fd ff ff       	jmp    0xc4ca60
  c4ccad:	00 00                	add    BYTE PTR [rax],al
  c4ccaf:	00 48 8b             	add    BYTE PTR [rax-0x75],cl
  c4ccb2:	8c c5                	mov    ebp,es
  c4ccb4:	98                   	cwde
  c4ccb5:	03 00                	add    eax,DWORD PTR [rax]
  c4ccb7:	00 e9                	add    cl,ch
  c4ccb9:	a3 fd ff ff 00 00 00 	movabs ds:0x8948000000fffffd,eax
  c4ccc0:	48 89 
  c4ccc2:	c0 e9 98             	shr    cl,0x98
  c4ccc5:	fc                   	cld
  c4ccc6:	ff                   	(bad)
  c4ccc7:	ff 00                	inc    DWORD PTR [rax]
  c4ccc9:	00 00                	add    BYTE PTR [rax],al
  c4cccb:	00 00                	add    BYTE PTR [rax],al
  c4cccd:	00 00                	add    BYTE PTR [rax],al
  c4cccf:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4ccd2:	c0 e9 88             	shr    cl,0x88
  c4ccd5:	fc                   	cld
  c4ccd6:	ff                   	(bad)
  c4ccd7:	ff 00                	inc    DWORD PTR [rax]
  c4ccd9:	00 00                	add    BYTE PTR [rax],al
  c4ccdb:	00 00                	add    BYTE PTR [rax],al
  c4ccdd:	00 00                	add    BYTE PTR [rax],al
  c4ccdf:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4cce2:	c8 e9 78 fc          	enter  0x78e9,0xfc
  c4cce6:	ff                   	(bad)
  c4cce7:	ff 00                	inc    DWORD PTR [rax]
  c4cce9:	00 00                	add    BYTE PTR [rax],al
  c4cceb:	00 00                	add    BYTE PTR [rax],al
  c4cced:	00 00                	add    BYTE PTR [rax],al
  c4ccef:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4ccf2:	c8 e9 68 fc          	enter  0x68e9,0xfc
  c4ccf6:	ff                   	(bad)
  c4ccf7:	ff 00                	inc    DWORD PTR [rax]
  c4ccf9:	00 00                	add    BYTE PTR [rax],al
  c4ccfb:	00 00                	add    BYTE PTR [rax],al
  c4ccfd:	00 00                	add    BYTE PTR [rax],al
  c4ccff:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4cd02:	c0 e9 58             	shr    cl,0x58
  c4cd05:	fc                   	cld
  c4cd06:	ff                   	(bad)
  c4cd07:	ff 00                	inc    DWORD PTR [rax]
  c4cd09:	00 00                	add    BYTE PTR [rax],al
  c4cd0b:	00 00                	add    BYTE PTR [rax],al
  c4cd0d:	00 00                	add    BYTE PTR [rax],al
  c4cd0f:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4cd12:	f8                   	clc
  c4cd13:	e9 48 fc ff ff       	jmp    0xc4c960
	...
  c4cd20:	48 89 c0             	mov    rax,rax
  c4cd23:	e9 38 fc ff ff       	jmp    0xc4c960
	...
  c4cd30:	48 89 c8             	mov    rax,rcx
  c4cd33:	e9 28 fc ff ff       	jmp    0xc4c960
	...
  c4cd40:	4c 89 c1             	mov    rcx,r8
  c4cd43:	e9 18 fd ff ff       	jmp    0xc4ca60
	...
  c4cd50:	4c 89 c1             	mov    rcx,r8
  c4cd53:	e9 08 fd ff ff       	jmp    0xc4ca60
	...
  c4cd60:	4c 89 c1             	mov    rcx,r8
  c4cd63:	e9 f8 fc ff ff       	jmp    0xc4ca60
	...
  c4cd70:	48 89 c9             	mov    rcx,rcx
  c4cd73:	e9 e8 fc ff ff       	jmp    0xc4ca60
	...
  c4cd80:	48 89 c1             	mov    rcx,rax
  c4cd83:	e9 d8 fc ff ff       	jmp    0xc4ca60
	...
  c4cd90:	48 89 c9             	mov    rcx,rcx
  c4cd93:	e9 c8 fc ff ff       	jmp    0xc4ca60
	...
  c4cda0:	48 89 d2             	mov    rdx,rdx
  c4cda3:	e9 38 fd ff ff       	jmp    0xc4cae0
	...
  c4cdb0:	48 8b 42 10          	mov    rax,QWORD PTR [rdx+0x10]
  c4cdb4:	e9 a7 fb ff ff       	jmp    0xc4c960
  c4cdb9:	00 00                	add    BYTE PTR [rax],al
  c4cdbb:	00 00                	add    BYTE PTR [rax],al
  c4cdbd:	00 00                	add    BYTE PTR [rax],al
  c4cdbf:	00 49 89             	add    BYTE PTR [rcx-0x77],cl
  c4cdc2:	c9                   	leave
  c4cdc3:	e9 18 fb ff ff       	jmp    0xc4c8e0
	...
  c4cdd0:	48 89 c8             	mov    rax,rcx
  c4cdd3:	e9 88 fb ff ff       	jmp    0xc4c960
	...
  c4cde0:	48 89 c9             	mov    rcx,rcx
  c4cde3:	e9 78 fc ff ff       	jmp    0xc4ca60
	...
  c4cdf0:	4c 89 c8             	mov    rax,r9
  c4cdf3:	e9 68 fb ff ff       	jmp    0xc4c960
	...
  c4ce00:	48 89 c8             	mov    rax,rcx
  c4ce03:	e9 58 fb ff ff       	jmp    0xc4c960
	...
  c4ce10:	48 8b 51 98          	mov    rdx,QWORD PTR [rcx-0x68]
  c4ce14:	e9 c7 fc ff ff       	jmp    0xc4cae0
  c4ce19:	00 00                	add    BYTE PTR [rax],al
  c4ce1b:	00 00                	add    BYTE PTR [rax],al
  c4ce1d:	00 00                	add    BYTE PTR [rax],al
  c4ce1f:	00 48 8b             	add    BYTE PTR [rax-0x75],cl
  c4ce22:	51                   	push   rcx
  c4ce23:	98                   	cwde
  c4ce24:	e9 b7 fc ff ff       	jmp    0xc4cae0
  c4ce29:	00 00                	add    BYTE PTR [rax],al
  c4ce2b:	00 00                	add    BYTE PTR [rax],al
  c4ce2d:	00 00                	add    BYTE PTR [rax],al
  c4ce2f:	00 48 8b             	add    BYTE PTR [rax-0x75],cl
  c4ce32:	81 c0 00 00 00 e9    	add    eax,0xe9000000
  c4ce38:	24 fb                	and    al,0xfb
  c4ce3a:	ff                   	(bad)
  c4ce3b:	ff 00                	inc    DWORD PTR [rax]
  c4ce3d:	00 00                	add    BYTE PTR [rax],al
  c4ce3f:	00 48 89             	add    BYTE PTR [rax-0x77],cl
  c4ce42:	c9                   	leave
  c4ce43:	e9 18 fc ff ff       	jmp    0xc4ca60
	...
  c4ce50:	4d 89 ca             	mov    r10,r9
  c4ce53:	e9 08 f8 ff ff       	jmp    0xc4c660
	...
  c4ce60:	48 89 c9             	mov    rcx,rcx
  c4ce63:	e9 f8 fb ff ff       	jmp    0xc4ca60
	...
  c4ce70:	48 89 c8             	mov    rax,rcx
  c4ce73:	e9 e8 fa ff ff       	jmp    0xc4c960
	...
  c4ce80:	48 89 c9             	mov    rcx,rcx
  c4ce83:	e9 d8 fb ff ff       	jmp    0xc4ca60
	...
  c4ce90:	48 89 c8             	mov    rax,rcx
  c4ce93:	e9 c8 fa ff ff       	jmp    0xc4c960
	...
  c4cea0:	48 89 c8             	mov    rax,rcx
  c4cea3:	e9 b8 fa ff ff       	jmp    0xc4c960
	...
  c4ceb0:	49 89 c8             	mov    r8,rcx
  c4ceb3:	e9 a8 f9 ff ff       	jmp    0xc4c860
	...
  c4cec0:	48 89 ca             	mov    rdx,rcx
  c4cec3:	e9 18 fc ff ff       	jmp    0xc4cae0
	...
  c4ced0:	48 89 c8             	mov    rax,rcx
  c4ced3:	e9 88 fa ff ff       	jmp    0xc4c960
	...
  c4cee0:	48 89 c1             	mov    rcx,rax
  c4cee3:	e9 78 fb ff ff       	jmp    0xc4ca60
	...
  c4cef0:	48 8b 01             	mov    rax,QWORD PTR [rcx]
  c4cef3:	e9 68 fa ff ff       	jmp    0xc4c960
	...
  c4cf00:	48 89 c9             	mov    rcx,rcx
  c4cf03:	e9 58 fb ff ff       	jmp    0xc4ca60
	...
  c4cf10:	4c 89 c1             	mov    rcx,r8
  c4cf13:	e9 48 fb ff ff       	jmp    0xc4ca60
	...
  c4cf20:	48 89 c8             	mov    rax,rcx
  c4cf23:	e9 38 fa ff ff       	jmp    0xc4c960
	...
  c4cf30:	48 89 c0             	mov    rax,rax
  c4cf33:	e9 28 fa ff ff       	jmp    0xc4c960
	...
  c4cf40:	48 8b 82 c0 00 00 00 	mov    rax,QWORD PTR [rdx+0xc0]
  c4cf47:	e9 14 fa ff ff       	jmp    0xc4c960
  c4cf4c:	00 00                	add    BYTE PTR [rax],al
  c4cf4e:	00 00                	add    BYTE PTR [rax],al
  c4cf50:	48 89 c9             	mov    rcx,rcx
  c4cf53:	e9 08 fb ff ff       	jmp    0xc4ca60
	...
  c4cf60:	4c 89 c2             	mov    rdx,r8
  c4cf63:	e9 78 fb ff ff       	jmp    0xc4cae0
	...
  c4cf70:	48 89 c8             	mov    rax,rcx
  c4cf73:	e9 e8 f9 ff ff       	jmp    0xc4c960
	...
  c4cf80:	48 89 c8             	mov    rax,rcx
  c4cf83:	e9 d8 f9 ff ff       	jmp    0xc4c960
	...
  c4cf90:	48 89 c1             	mov    rcx,rax
  c4cf93:	e9 c8 fa ff ff       	jmp    0xc4ca60
	...
  c4cfa0:	48 8b 4c c4 50       	mov    rcx,QWORD PTR [rsp+rax*8+0x50]
  c4cfa5:	e9 b6 fa ff ff       	jmp    0xc4ca60
  c4cfaa:	00 00                	add    BYTE PTR [rax],al
  c4cfac:	00 00                	add    BYTE PTR [rax],al
  c4cfae:	00 00                	add    BYTE PTR [rax],al
  c4cfb0:	48 8b 4c c4 50       	mov    rcx,QWORD PTR [rsp+rax*8+0x50]
  c4cfb5:	e9 a6 fa ff ff       	jmp    0xc4ca60
  c4cfba:	00 00                	add    BYTE PTR [rax],al
  c4cfbc:	00 00                	add    BYTE PTR [rax],al
  c4cfbe:	00 00                	add    BYTE PTR [rax],al
  c4cfc0:	48 89 c9             	mov    rcx,rcx
  c4cfc3:	e9 98 fa ff ff       	jmp    0xc4ca60

; ========================================================================
; Fragment B (fothk): 0x00C4D140 .. 0x00C4D379
; ========================================================================
0000000000c4d140 <.data>:
  c4d140:	48 89 c9             	mov    rcx,rcx
  c4d143:	e9 18 f9 ff ff       	jmp    0xc4ca60
  c4d150:	48 89 c8             	mov    rax,rcx
  c4d153:	e9 08 f8 ff ff       	jmp    0xc4c960
  c4d160:	4c 89 f0             	mov    rax,r14
  c4d163:	e9 f8 f7 ff ff       	jmp    0xc4c960
  c4d170:	48 8b 4c c3 08       	mov    rcx,QWORD PTR [rbx+rax*8+0x8]
  c4d175:	e9 e6 f8 ff ff       	jmp    0xc4ca60
  c4d180:	48 8b 4c c3 08       	mov    rcx,QWORD PTR [rbx+rax*8+0x8]
  c4d185:	e9 d6 f8 ff ff       	jmp    0xc4ca60
  c4d190:	48 89 c8             	mov    rax,rcx
  c4d193:	e9 c8 f7 ff ff       	jmp    0xc4c960
  c4d1a0:	48 89 c8             	mov    rax,rcx
  c4d1a3:	e9 b8 f7 ff ff       	jmp    0xc4c960
  c4d1b0:	48 89 c9             	mov    rcx,rcx
  c4d1b3:	e9 a8 f8 ff ff       	jmp    0xc4ca60
  c4d1c0:	48 8b 97 60 63 00 00 	mov    rdx,QWORD PTR [rdi+0x6360]
  c4d1c7:	e9 14 f9 ff ff       	jmp    0xc4cae0
  c4d1d0:	48 89 d0             	mov    rax,rdx
  c4d1d3:	e9 88 f7 ff ff       	jmp    0xc4c960
  c4d1e0:	48 89 c0             	mov    rax,rax
  c4d1e3:	e9 78 f7 ff ff       	jmp    0xc4c960
  c4d1f0:	48 8b 40 08          	mov    rax,QWORD PTR [rax+0x8]
  c4d1f4:	e9 67 f7 ff ff       	jmp    0xc4c960
  c4d200:	48 89 c8             	mov    rax,rcx
  c4d203:	e9 58 f7 ff ff       	jmp    0xc4c960
  c4d210:	48 89 ca             	mov    rdx,rcx
  c4d213:	e9 c8 f8 ff ff       	jmp    0xc4cae0
  c4d220:	49 89 c1             	mov    r9,rax
  c4d223:	e9 b8 f6 ff ff       	jmp    0xc4c8e0
  c4d230:	48 89 c9             	mov    rcx,rcx
  c4d233:	e9 28 f8 ff ff       	jmp    0xc4ca60
  c4d240:	48 89 c9             	mov    rcx,rcx
  c4d243:	e9 18 f8 ff ff       	jmp    0xc4ca60
  c4d250:	48 8b 4a 10          	mov    rcx,QWORD PTR [rdx+0x10]
  c4d254:	e9 07 f8 ff ff       	jmp    0xc4ca60
  c4d260:	4b 8b 4c c1 10       	mov    rcx,QWORD PTR [r9+r8*8+0x10]
  c4d265:	e9 f6 f7 ff ff       	jmp    0xc4ca60
  c4d270:	48 89 e8             	mov    rax,rbp
  c4d273:	e9 e8 f6 ff ff       	jmp    0xc4c960
  c4d280:	49 89 f9             	mov    r9,rdi
  c4d283:	e9 58 f6 ff ff       	jmp    0xc4c8e0
  c4d290:	48 89 c0             	mov    rax,rax
  c4d293:	e9 c8 f6 ff ff       	jmp    0xc4c960
  c4d2a0:	48 89 c0             	mov    rax,rax
  c4d2a3:	e9 b8 f6 ff ff       	jmp    0xc4c960
  c4d2b0:	48 89 c8             	mov    rax,rcx
  c4d2b3:	e9 a8 f6 ff ff       	jmp    0xc4c960
  c4d2c0:	48 89 c9             	mov    rcx,rcx
  c4d2c3:	e9 98 f7 ff ff       	jmp    0xc4ca60
  c4d2d0:	48 89 c9             	mov    rcx,rcx
  c4d2d3:	e9 88 f7 ff ff       	jmp    0xc4ca60
  c4d2e0:	48 8b 88 60 63 00 00 	mov    rcx,QWORD PTR [rax+0x6360]
  c4d2e7:	e9 74 f7 ff ff       	jmp    0xc4ca60
  c4d2f0:	48 8b 44 24 28       	mov    rax,QWORD PTR [rsp+0x28]
  c4d2f5:	e9 66 f6 ff ff       	jmp    0xc4c960
  c4d300:	49 89 c4             	mov    r12,rax
  c4d303:	e9 d8 f3 ff ff       	jmp    0xc4c6e0
  c4d310:	49 89 c5             	mov    r13,rax
  c4d313:	e9 48 f4 ff ff       	jmp    0xc4c760
  c4d320:	48 8b 6f 98          	mov    rbp,QWORD PTR [rdi-0x68]
  c4d324:	e9 b7 f6 ff ff       	jmp    0xc4c9e0
  c4d330:	4d 89 f7             	mov    r15,r14
  c4d333:	e9 a8 f4 ff ff       	jmp    0xc4c7e0
  c4d340:	49 89 cf             	mov    r15,rcx
  c4d343:	e9 98 f4 ff ff       	jmp    0xc4c7e0
  c4d350:	49 89 cc             	mov    r12,rcx
  c4d353:	e9 88 f3 ff ff       	jmp    0xc4c6e0
  c4d360:	48 8b 88 c0 00 00 00 	mov    rcx,QWORD PTR [rax+0xc0]
  c4d367:	e9 f4 f6 ff ff       	jmp    0xc4ca60
  c4d370:	48 8b 0c 28          	mov    rcx,QWORD PTR [rax+rbp*1]
  c4d374:	e9 e7 f6 ff ff       	jmp    0xc4ca60

## 📌  SignIn
사용자 로그인 

### ✔️ AuthController
### 💻 code
<details>
<summary>/controller/auth/AuthController.java</summary>
<pre><code>
    @PostMapping("/signin") // endpoint에는 소문자만 사용가능
    public ApiResponse<TokenResponseDto> signIn(@Valid @RequestBody MemberLoginRequestDto request) {
        TokenResponseDto response = authService.signIn(request.getEmail(), request.getPassword());
        return ApiResponse.success(response);
    }
</pre></code>
</details>

---

### ✔️ AuthService
1. Login id/pw를 기반으로 Authentication 객체 생성
이때 authentication 는 인증 여부를 확인하는 authenticated 값이 false
2. 실제 검증 (사용자 비밀번호 체크)이 이뤄지는 부분
authenticate 메서드가 실행될 때 CustomUserDetailsService 에서 만든
loadUserByUsername 메서드가 실행

### 💻 code
<details>
<summary>/service/auth/AuthService.java</summary>
<pre><code>
@Transactional
    public TokenResponseDto signIn(String email, String password) {

        UsernamePasswordAuthenticationToken authenticationToken =
                new UsernamePasswordAuthenticationToken(email, password);

        Authentication authentication =
                authenticationManagerBuilder.getObject().authenticate(authenticationToken);

        TokenResponseDto tokenResponseDto = jwtTokenProvider.generateToken(authentication);

        return tokenResponseDto;
    }
</pre></code>
</details>

---

### ✔️ TokenResponseDto
JWT 의 모든 것을 다 담았지만, accessToken만 응답으로 전할 예정 
### 💻 code
<details>
<summary>/common/config/security/dto/TokenResponseDto.java</summary>
<pre><code>
@Builder
@Data
@AllArgsConstructor
public class TokenResponseDto { // 클라이언트에 토큰을 보내기 위한 DTO

    private String grantType; // JWT에 대한 인증 타입으로, 여기서는 Bearer 사용
    private String accessToken;
    private String refreshToken;
}
</pre></code>
</details>



## 📌 SignIn
JWT를 이용한 사용자 로그인 
</br>

### ✔️ JwtTokenProvider 
* JWT 토큰 생성
* 토큰 복호화 및 정보 추출
* 토큰 유효성 검증의 기능이 구현 된 클래스 

### 💻 code

<details>
<summary>/common/config/security/JwtTokenProvider.java</summary>
<pre><code>
@Slf4j
@Component
public class JwtTokenProvider { // JWT 토큰 생성, 토큰 복호화 및 정보 추출, 토큰 유효성 검증의 기능이 구현된 클래스

    private final Key key;

    public JwtTokenProvider(@Value("${jwt.secret}") String secretKey) {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        this.key = Keys.hmacShaKeyFor(keyBytes);
    }

    // 유저 정보를 가지고 AccessToken, RefreshToken을 생성하는 메서드
    public TokenResponseDto generateToken(Authentication authentication) {
        // 권한 가져오기
        String authorities = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.joining(","));

        long now = (new Date()).getTime();

        //Access Token 생성
        Date accessTokenExpiresIn = new Date(now + 86400000);
        String accessToken = Jwts.builder()
                .setSubject(authentication.getName())
                .claim("auth", authorities)
                .setExpiration(accessTokenExpiresIn)
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();

        // Refresh Token 생성, accessToken에서 subject, claim이 없다.
        String refreshToken = Jwts.builder()
                .setExpiration(new Date(now + 86400000))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();

        return TokenResponseDto.builder()
                .grantType("Bearer")
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
    }

    // JWT 토큰을 복호화하여 토큰에 들어있는 정보를 꺼내는 메서드
    public Authentication getAuthentication(String accessToken) {
        // 토큰 복호화
        Claims claims = parseClaims(accessToken);

        if (claims.get("auth") == null) {
            throw new UnAuthorizedException(
                    String.format("권한 정보가 없는 토큰입니다."),
                    ErrorCode.UNAUTHORIZED_EXCEPTION);
        }

        Collection<? extends GrantedAuthority> authorities =
                Arrays.stream(claims.get("auth").toString().split(","))
                        .map(SimpleGrantedAuthority::new)
                        .collect(Collectors.toList());

        // UserDetails 객체를 만들어서 Authentication 리턴
        UserDetails principal = new User(claims.getSubject(), "", authorities);
        return new UsernamePasswordAuthenticationToken(principal, "", authorities);
    }

    // 토큰 정보를 검증하는 메서드
    public boolean validateToken(String token) {
        try {
            Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token);
            return true;
        } catch (io.jsonwebtoken.security.SecurityException | MalformedJwtException e) {
            log.info("Invalid JWT Token", e);
        } catch (ExpiredJwtException e) {
            log.info("Expired JWT Token", e);
        } catch (UnsupportedJwtException e) {
            log.info("Unsupported JWT Token", e);
        } catch (IllegalArgumentException e) {
            log.info("JWT claims string is empty.", e);
        }
        return false;
    }

    private Claims parseClaims(String accessToken) {
        try {
            return Jwts.parserBuilder()
                    .setSigningKey(key)
                    .build()
                    .parseClaimsJws(accessToken)
                    .getBody();
        } catch (ExpiredJwtException e) {
            return e.getClaims();
        }
    }

}
</pre></code>
</details>

---

### ✔️ Filter
* 클라이언트 요청 시 JWT 인증을 하기 위해 설치하는 커스텀 필터
* UsernamePasswordAuthenticationFilter 이전에 실행 
 
### 💻 code
<details>
<summary>/common/config/security/JwtAuthenticationFilter.java</summary>
<pre><code>
@RequiredArgsConstructor
public class JwtAuthenticationFilter extends GenericFilterBean {

    private final JwtTokenProvider jwtTokenProvider;

    @Override
    public void doFilter(ServletRequest request,
                         ServletResponse response,
                         FilterChain chain
    ) throws IOException, ServletException {

        // 1. Request Header에서 JWT 토큰 추출
        String token = resolveToken((HttpServletRequest) request);

        // 2. validateToken으로 토큰 유효성 검사
        if (token != null && jwtTokenProvider.validateToken(token)) {
            Authentication authentication = jwtTokenProvider.getAuthentication(token);
            SecurityContextHolder.getContext().setAuthentication(authentication);
        }
        chain.doFilter(request, response);
    }

    private String resolveToken(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer")) {
            return bearerToken.substring(7);
        }
        return null;
    }
}
</pre></code>
</details>

---
### ✔️ SecurityConfig
### 💻 code
<details>
<summary>/common/config/security/SecurityConfig.java</summary>
<pre><code>
@Configuration
@EnableWebSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtTokenProvider jwtTokenProvider;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    // authenticationManager를 Bean 등록
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration authenticationConfiguration) throws Exception {
        return authenticationConfiguration.getAuthenticationManager();
    }

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .httpBasic().disable()
                .csrf().disable()
                .sessionManagement().sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                .and()
                .authorizeRequests()
                .antMatchers("/v1/auth/**").permitAll()
                .antMatchers("/members/test").hasRole("USER")
                .anyRequest().authenticated()
                .and()
                .addFilterBefore(new JwtAuthenticationFilter(jwtTokenProvider),
                        UsernamePasswordAuthenticationFilter.class);
        return http.build();
    }
}
</pre></code>
</details>

---

</pre></code>
</details>

### ✔️ CustomuserDetailsService
### 💻 code
<details>
<summary>/common/config/security/CustomuserDetailsService.java</summary>
<pre><code>
@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

    private final MemberRepository memberRepository;
    private final PasswordEncoder passwordEncoder;

    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return memberRepository.findByEmail(username)
                .map(member -> createUserDetails(member))
                .orElseThrow(() -> new UsernameNotFoundException("해당하는 회원을 찾을 수 없습니다."));
    }

    // 해당하는 Member 의 데이터가 존재한다면 User 객체로 만들어서 리턴
    private UserDetails createUserDetails(Member member) {
        return new SecurityUser(member);
    }
}
}
</pre></code>
</details>

---

### ✔️ SecurityUser
### 💻 code
<details>
<summary>/common/config/security/SecurityUser.java</summary>
<pre><code>
@Getter
public class SecurityUser extends User {

    private Member member;

    public SecurityUser(Member member) {
        super(member.getEmail(), member.getPassword(),
                AuthorityUtils.createAuthorityList(member.getRole().toString()));
        this.member = member;
    }
}

---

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
### 💻 code
<details>
<summary>/controller/auth/AuthService.java</summary>
<pre><code>
@Transactional
    public TokenResponseDto signIn(String email, String password) {

        // 1. Login id/pw를 기반으로 Authentication 객체 생성
        // 이때 authentication 는 인증 여부를 확인하는 authenticated 값이 false
        UsernamePasswordAuthenticationToken authenticationToken =
                new UsernamePasswordAuthenticationToken(email, password);

         // 2. 실제 검증 (사용자 비밀번호 체크)이 이뤄지는 부분
         // authenticate 메서드가 실행될 때 CustomUserDetailsService 에서 만든
         // loadUserByUsername 메서드가 실행
        Authentication authentication =
                authenticationManagerBuilder.getObject().authenticate(authenticationToken);

        TokenResponseDto tokenResponseDto = jwtTokenProvider.generateToken(authentication);

        return tokenResponseDto;
    }
</pre></code>
</details>

---

### ✔️ TokenResponseDto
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



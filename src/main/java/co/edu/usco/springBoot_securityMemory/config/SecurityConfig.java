package co.edu.usco.springBoot_securityMemory.config;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;

@Configuration
public class SecurityConfig {

    @Autowired
    private UserDetailsService userDetailsService;

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.csrf().disable()
            .authorizeHttpRequests(auth -> auth
                // recursos públicos
                .requestMatchers("/login", "/css/**", "/js/**").permitAll()

                // Usuarios (ROLE_USER) y administradores pueden CREAR items via POST en /user/items
                .requestMatchers(HttpMethod.POST, "/user/items/**").hasAnyRole("USER", "ADMIN")
                // permitir que usuarios accedan al formulario de creación
                .requestMatchers(HttpMethod.GET, "/user/items/new").hasAnyRole("USER", "ADMIN")

                // Lectura, edición y borrado de items sólo para ADMIN
                .requestMatchers(HttpMethod.GET, "/admin/**").hasRole("ADMIN")
                // permitir que tanto USER como ADMIN accedan a las páginas de usuario (home, items list)
                .requestMatchers(HttpMethod.GET, "/user/**").hasAnyRole("USER", "ADMIN")
                .requestMatchers(HttpMethod.PUT, "/**/items/**").hasRole("ADMIN")
                .requestMatchers(HttpMethod.DELETE, "/**/items/**").hasRole("ADMIN")

                // Gestión de usuarios (crear/editar/eliminar) sólo ADMIN
                .requestMatchers("/admin/users/**").hasRole("ADMIN")

                // fallback: cualquier request autenticada
                .anyRequest().authenticated()
            )
            .formLogin(form -> form
                .loginPage("/login")
                .permitAll()
                .successHandler(roleBasedSuccessHandler())
            )
            .logout(logout -> logout.permitAll()            
            		.logoutUrl("/logout")
                    .logoutSuccessUrl("/login?logout")
                    .invalidateHttpSession(true)
                    .deleteCookies("JSESSIONID")
            ).headers(headers -> headers
                    .cacheControl(cache -> cache.disable()) // desactiva lo automático
                    .defaultsDisabled()
                    .cacheControl()
            		);
        

        return http.build();
    }

    @Bean
    public AuthenticationSuccessHandler roleBasedSuccessHandler() {
        return new AuthenticationSuccessHandler() {
            @Override
            public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                Authentication authentication) throws IOException, ServletException {
                for (GrantedAuthority auth : authentication.getAuthorities()) {
                    String role = auth.getAuthority();
                    if (role.equals("ROLE_ADMIN")) {
                        response.sendRedirect("/admin/home");
                        return;
                    } else if (role.equals("ROLE_USER")) {
                        response.sendRedirect("/user/home");
                        return;
                    }
                }
                response.sendRedirect("/");
            }
        };
    }
}
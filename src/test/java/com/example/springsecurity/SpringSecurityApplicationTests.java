package com.example.springsecurity;

import com.example.springsecurity.auth.dtos.AccessToken;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.convention.TestBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.ObjectMapper;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
		"spring.datasource.url=jdbc:h2:mem:login;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_ON_EXIT=FALSE",
		"spring.datasource.username=sa",
		"spring.datasource.password="
})
@AutoConfigureMockMvc
@ActiveProfiles("demo")
class SpringSecurityApplicationTests {

	@Autowired MockMvc mvc;
	@Autowired ObjectMapper json;
	@Autowired JwtDecoder decoder;

	@TestBean(enforceOverride = true)
	KeyPair accessKeys;

	static KeyPair accessKeys() throws NoSuchAlgorithmException {
		var generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		return generator.generateKeyPair();
	}

	@Test
	void newMemberCanLogInAndUseBearerToken() throws Exception {
		String credentials = """
				{"username":"lina","password":"a long test password"}
				""";
		postJson("/auth/register", credentials).andExpect(status().isCreated());
		String bearer = login(credentials);

		mvc.perform(get("/me").header("Authorization", bearer))
				.andExpect(status().isOk())
				.andExpect(content().string("lina"));
		mvc.perform(get("/tasks/unassigned").header("Authorization", bearer))
				.andExpect(status().isForbidden());
	}

	@Test
	void managerCanOpenUnassignedTasks() throws Exception {
		String bearer = login("""
				{"username":"adam","password":"manager-demo"}
				""");
		mvc.perform(get("/tasks/unassigned").header("Authorization", bearer))
				.andExpect(status().isOk());
	}

	@Test
	void wrongPasswordAndUnknownUsernameReturnTheSameError() throws Exception {
		for (String username : new String[]{"sara", "unknown"}) {
			postJson("/auth/login", """
					{"username":"%s","password":"wrong"}
					""".formatted(username))
					.andExpect(status().isUnauthorized())
					.andExpect(content().json("""
							{"error":"invalid_credentials"}
							"""));
		}
	}

	@Test
	void loginRequiresCsrfAndValidInput() throws Exception {
		mvc.perform(post("/auth/login").contentType(MediaType.APPLICATION_JSON)
						.content("""
								{"username":"sara","password":"member-demo"}
								"""))
				.andExpect(status().isForbidden());
		postJson("/auth/login", """
				{"username":"sara"}
				""")
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error").value("invalid_login_request"));
	}

	@Test
	void protectedEndpointRequiresValidBearerToken() throws Exception {
		mvc.perform(get("/me")).andExpect(status().isUnauthorized());
		mvc.perform(get("/me").with(httpBasic("sara", "member-demo")))
				.andExpect(status().isUnauthorized());
		mvc.perform(get("/me").header("Authorization", "Bearer invalid"))
				.andExpect(status().isUnauthorized());
	}

	private String login(String credentials) throws Exception {
		var response = postJson("/auth/login", credentials)
				.andExpect(status().isOk())
				.andExpect(header().string("Cache-Control", "no-store"))
				.andReturn().getResponse();
		var token = json.readValue(response.getContentAsString(), AccessToken.class);
		assertThat(token.tokenType()).isEqualTo("Bearer");
		assertThat(token.expiresIn()).isEqualTo(300);
		assertThat(token.accessToken()).isNotBlank();
		var jwt = decoder.decode(token.accessToken());
		assertThat(jwt.getIssuer()).hasToString("https://tasks.example.test");
		assertThat(jwt.getAudience()).containsExactly("task-manager-api");
		assertThat(jwt.getExpiresAt()).isEqualTo(jwt.getIssuedAt().plusSeconds(token.expiresIn()));
		return token.tokenType() + " " + token.accessToken();
	}

	private ResultActions postJson(String path, String body) throws Exception {
		var csrf = mvc.perform(get("/auth/csrf"))
				.andExpect(status().isOk())
				.andExpect(cookie().exists("XSRF-TOKEN"))
				.andReturn().getResponse();
		return mvc.perform(post(path)
				.cookie(csrf.getCookie("XSRF-TOKEN"))
				.header("X-XSRF-TOKEN", csrf.getContentAsString())
				.contentType(MediaType.APPLICATION_JSON)
				.content(body));
	}

}

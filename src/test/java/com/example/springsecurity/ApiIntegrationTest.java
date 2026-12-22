package com.example.springsecurity;

import com.example.springsecurity.auth.tokens.TokenPair;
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

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// H2 needs an alias for the PostgreSQL timestamp type in the existing V4 migration.
@SpringBootTest(properties = {
		"spring.datasource.url=jdbc:h2:mem:login;MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DB_CLOSE_ON_EXIT=FALSE"
				+ ";INIT=CREATE DOMAIN IF NOT EXISTS TIMESTAMPTZ AS TIMESTAMP WITH TIME ZONE",
		"spring.datasource.username=sa",
		"spring.datasource.password="
})
@AutoConfigureMockMvc
@ActiveProfiles("demo")
abstract class ApiIntegrationTest {

	static final String MEMBER = """
			{"username":"sara","password":"member-demo"}
			""";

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

	String login(String credentials) throws Exception {
		var token = loginPair(credentials);
		return token.tokenType() + " " + token.accessToken();
	}

	TokenPair loginPair(String credentials) throws Exception {
		var response = postJson("/auth/login", credentials)
				.andExpect(status().isOk())
				.andExpect(header().string("Cache-Control", "no-store"))
				.andReturn().getResponse();
		return json.readValue(response.getContentAsString(), TokenPair.class);
	}

	ResultActions postJson(String path, String body) throws Exception {
		return mvc.perform(post(path).contentType(MediaType.APPLICATION_JSON).content(body));
	}
}

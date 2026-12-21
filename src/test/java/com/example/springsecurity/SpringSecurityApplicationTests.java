package com.example.springsecurity;

import org.junit.jupiter.api.Test;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class SpringSecurityApplicationTests extends ApiIntegrationTest {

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
	void loginRejectsMissingPassword() throws Exception {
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
}

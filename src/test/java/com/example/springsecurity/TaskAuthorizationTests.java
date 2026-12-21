package com.example.springsecurity;

import com.example.springsecurity.tasks.TaskRepository;
import com.example.springsecurity.tasks.dtos.TaskView;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class TaskAuthorizationTests extends ApiIntegrationTest {

	private static final String MANAGER = """
			{"username":"adam","password":"manager-demo"}
			""";
	private static final String MEMBER = """
			{"username":"sara","password":"member-demo"}
			""";
	private static final String NEW_TASK = """
			{"title":"Fix the checkout button"}
			""";

	@Autowired TaskRepository tasks;
	@Autowired JdbcTemplate jdbc;

	@Test
	void everyTaskOperationRequiresAuthentication() throws Exception {
		for (var request : List.of(get("/tasks/unassigned"), get("/tasks/mine"), get("/tasks/1"),
				post("/tasks").contentType(APPLICATION_JSON).content(NEW_TASK),
				assign(1, "sara"), post("/tasks/1/complete"))) {
			mvc.perform(request).andExpect(status().isUnauthorized());
		}
		mvc.perform(get("/tasks/1").with(httpBasic("sara", "member-demo")))
				.andExpect(status().isUnauthorized());
	}

	@Test
	void membershipCannotBeUsedToCreateOrAssignTasks() throws Exception {
		String member = login(MEMBER);
		long count = tasks.count();
		as(member, post("/tasks").contentType(APPLICATION_JSON).content(NEW_TASK))
				.andExpect(status().isForbidden());
		assertThat(tasks.count()).isEqualTo(count);

		long id = createTask(login(MANAGER));
		as(member, get("/tasks/unassigned")).andExpect(status().isForbidden());
		as(member, assign(id, "sara")).andExpect(status().isForbidden());
		as(member, get("/tasks/{id}", id)).andExpect(status().isNotFound());
		as(member, post("/tasks/{id}/complete", id)).andExpect(status().isNotFound());
		var task = tasks.findById(id).orElseThrow();
		assertThat(task.getAssigneeId()).isNull();
		assertThat(task.isCompleted()).isFalse();
	}

	@Test
	void managerCanAssignOnceToAMemberButCannotActAsTheOwner() throws Exception {
		String manager = login(MANAGER);
		long id = createTask(manager);
		assertThat(taskIds(manager, "/tasks/unassigned")).contains(id);
		as(manager, assign(id, "adam")).andExpect(status().isBadRequest());
		as(manager, assign(id, "unknown")).andExpect(status().isNotFound());
		as(manager, assign(id, "sara")).andExpect(status().isOk());
		assertThat(taskIds(manager, "/tasks/unassigned")).doesNotContain(id);
		as(manager, assign(id, "sara")).andExpect(status().isConflict());

		as(manager, get("/tasks/mine")).andExpect(status().isForbidden());
		as(manager, get("/tasks/{id}", id)).andExpect(status().isForbidden());
		as(manager, post("/tasks/{id}/complete", id)).andExpect(status().isForbidden());
		as(manager, delete("/tasks/{id}", id)).andExpect(status().isForbidden());
		assertThat(tasks.findById(id).orElseThrow().isCompleted()).isFalse();
	}

	@Test
	void simultaneousAssignmentsGiveOnlyOneMemberAccess() throws Exception {
		String manager = login(MANAGER);
		String sara = login(MEMBER);
		String alex = registerMember("alex");
		long id = createTask(manager);
		var start = new CyclicBarrier(2);
		var pool = Executors.newFixedThreadPool(2);
		try {
			var first = pool.submit(() -> {
				start.await(5, TimeUnit.SECONDS);
				return as(manager, assign(id, "sara")).andReturn().getResponse().getStatus();
			});
			var second = pool.submit(() -> {
				start.await(5, TimeUnit.SECONDS);
				return as(manager, assign(id, "alex")).andReturn().getResponse().getStatus();
			});
			int saraStatus = first.get(10, TimeUnit.SECONDS);
			int alexStatus = second.get(10, TimeUnit.SECONDS);
			assertThat(List.of(saraStatus, alexStatus)).containsExactlyInAnyOrder(200, 409);
			as(sara, get("/tasks/{id}", id)).andExpect(saraStatus == 200 ? status().isOk() : status().isNotFound());
			as(alex, get("/tasks/{id}", id)).andExpect(alexStatus == 200 ? status().isOk() : status().isNotFound());
		} finally {
			pool.shutdownNow();
		}
	}

	@Test
	void onlyTheAssignedMemberCanListReadAndCompleteTheTask() throws Exception {
		String manager = login(MANAGER);
		String owner = login(MEMBER);
		String other = registerMember("nora");
		long id = createTask(manager);
		as(manager, assign(id, "sara")).andExpect(status().isOk());

		assertThat(taskIds(owner, "/tasks/mine")).contains(id);
		assertThat(taskIds(other, "/tasks/mine")).doesNotContain(id);
		as(other, get("/tasks/{id}", id)).andExpect(status().isNotFound());
		as(other, get("/tasks/{id}", id).param("username", "sara")).andExpect(status().isNotFound());
		as(other, post("/tasks/{id}/complete", id)).andExpect(status().isNotFound());
		as(other, get("/tasks/0")).andExpect(status().isNotFound());
		as(manager, assign(id, "nora")).andExpect(status().isConflict());

		as(owner, get("/tasks/{id}", id)).andExpect(status().isOk())
				.andExpect(jsonPath("$.completed").value(false));
		as(owner, post("/tasks/{id}/complete", id)).andExpect(status().isOk())
				.andExpect(jsonPath("$.completed").value(true));
		as(owner, get("/tasks/{id}", id)).andExpect(status().isOk())
				.andExpect(jsonPath("$.completed").value(true));
	}

	@Test
	void requestBodiesCannotGrantRolesOrChooseAnOwnerDuringCreation() throws Exception {
		postJson("/auth/register", """
				{"username":"sam","password":"a long test password","role":"MANAGER"}
				""").andExpect(status().isBadRequest());
		as(login(MANAGER), post("/tasks").contentType(APPLICATION_JSON).content("""
				{"title":"Test","assigneeId":1}
				""")).andExpect(status().isBadRequest());
	}

	@Test
	void existingTokenUsesCurrentRolesAndStopsWorkingAfterAccountRemoval() throws Exception {
		String bearer = registerMember("role_test");
		as(bearer, get("/tasks/unassigned")).andExpect(status().isForbidden());
		jdbc.update("""
				update account_roles set role_name = 'MANAGER'
				where account_id = (select id from accounts where username = 'role_test')
				""");
		as(bearer, get("/tasks/unassigned")).andExpect(status().isOk());
		as(bearer, get("/tasks/mine")).andExpect(status().isForbidden());
		jdbc.update("delete from accounts where username = 'role_test'");
		as(bearer, get("/tasks/unassigned")).andExpect(status().isUnauthorized());
	}

	private String registerMember(String username) throws Exception {
		String credentials = """
				{"username":"%s","password":"a long test password"}
				""".formatted(username);
		postJson("/auth/register", credentials).andExpect(status().isCreated());
		return login(credentials);
	}

	private long createTask(String manager) throws Exception {
		var response = as(manager, post("/tasks").contentType(APPLICATION_JSON).content(NEW_TASK))
				.andExpect(status().isCreated()).andReturn().getResponse();
		return json.readValue(response.getContentAsString(), TaskView.class).id();
	}

	private MockHttpServletRequestBuilder assign(long id, String username) {
		return post("/tasks/{id}/assign", id).contentType(APPLICATION_JSON).content("""
				{"username":"%s"}
				""".formatted(username));
	}

	private List<Long> taskIds(String bearer, String path) throws Exception {
		var response = as(bearer, get(path)).andExpect(status().isOk()).andReturn().getResponse();
		return Arrays.stream(json.readValue(response.getContentAsString(), TaskView[].class))
				.map(TaskView::id).toList();
	}

	private ResultActions as(String bearer, MockHttpServletRequestBuilder request) throws Exception {
		return mvc.perform(request.header("Authorization", bearer));
	}
}

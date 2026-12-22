package com.example.springsecurity.tasks;

public record TaskView(long id, String title, Long assigneeId, boolean completed) {

	public static TaskView from(Task task) {
		return new TaskView(
						task.getId(), task.getTitle(), task.getAssigneeId(), task.isCompleted()
		);
	}
}

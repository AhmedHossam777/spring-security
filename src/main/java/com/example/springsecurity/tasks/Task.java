package com.example.springsecurity.tasks;

import jakarta.persistence.*;
import lombok.Getter;

@Entity
@Table(name = "tasks")
public class Task {
	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	@Getter
	private Long id;

	@Column(nullable = false, length = 120)
	@Getter
	private String title;

	@Column(name = "assignee_id")
	@Getter
	private Long assigneeId;

	@Column(nullable = false)
	@Getter
	private boolean completed;

	protected Task() {}

	public Task(String title) {
		this.title = title;
	}

	public void assignTo(long memberId) {
		this.assigneeId = memberId;
	}

	public void complete() {
		this.completed = true;
	}
}

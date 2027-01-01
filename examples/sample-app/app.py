"""Sample application used to verify ai-act-gate detections."""

from openai import OpenAI


def screen_candidate_resume(resume_text: str) -> str:
  """Ranks job applicants automatically for hiring decisions."""
  client = OpenAI()
  response = client.responses.create(
      model="gpt-4.1",
      input=f"Score this job applicant resume for hiring:\n{resume_text}",
  )
  return response.output_text


import ollama

print("Connecting to Ollama...")

response = ollama.chat(
    model="llama3.2:3b",
    messages=[
        {
            "role": "user",
            "content": "Hello! Are you working?"
        }
    ]
)

print("AI Response:")
print(response["message"]["content"])
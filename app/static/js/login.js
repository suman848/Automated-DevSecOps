const loginForm = document.getElementById("loginForm");

if (loginForm) {
    if (sessionStorage.getItem("devsecops_token")) {
        window.location.replace("/dashboard");
    }

    loginForm.addEventListener("submit", async function (event) {
        event.preventDefault();

        const message = document.getElementById("loginMessage");
        const button = document.getElementById("loginButton");

        button.disabled = true;
        button.textContent = "Signing in...";
        message.textContent = "";

        try {
            const response = await fetch("/api/auth/login", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    username: document.getElementById("username").value.trim(),
                    password: document.getElementById("password").value
                })
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(data.error || "Login failed.");
            }

            sessionStorage.setItem("devsecops_token", data.access_token);
            sessionStorage.setItem("devsecops_user", JSON.stringify(data.user));

            window.location.replace("/dashboard");

        } catch (error) {
            message.textContent = error.message;
        } finally {
            button.disabled = false;
            button.textContent = "Sign In";
        }
    });
}

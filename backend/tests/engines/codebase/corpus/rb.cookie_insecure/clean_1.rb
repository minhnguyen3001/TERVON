# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def login(cookies, params)
    cookies[:session_id] = { value: params[:sid], secure: true, httponly: true }
  end
end

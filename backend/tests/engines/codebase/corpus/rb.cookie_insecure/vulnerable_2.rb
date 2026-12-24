# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def login(response, params)
    response.set_cookie('sid', value: params[:sid], httponly: false)
  end
end

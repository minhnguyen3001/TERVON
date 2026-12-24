# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def current_user(params)
    payload, _ = JWT.decode(params[:token], SIGNING_KEY, true, algorithm: 'HS256')
    payload
  end
end

# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def current_user(params)
    payload, _ = JWT.decode(params[:token], nil, true, { algorithm: 'none' })
    payload
  end
end
